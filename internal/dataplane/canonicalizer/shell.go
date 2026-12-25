// Package canonicalizer turns free-form command arguments into structured
// facts before policy sees them. Raw strings never reach OPA: shell and SQL
// are parsed into syntax trees, and anything that cannot be resolved to plain
// literals (expansions, substitutions, eval) is rejected here.
package canonicalizer

import (
	"fmt"
	"path"
	"slices"
	"strings"
	"sync"

	"mvdan.cc/sh/v3/syntax"
)

// IllegalError explains why a command was rejected before policy evaluation.
type IllegalError struct{ Reason string }

func (e *IllegalError) Error() string { return e.Reason }

func illegal(format string, args ...any) error {
	return &IllegalError{Reason: fmt.Sprintf(format, args...)}
}

// Command is one resolved simple command.
type Command struct {
	Program    string   `json:"program"`
	Path       string   `json:"path"`
	Flags      []string `json:"flags"`
	LongFlags  []string `json:"longFlags"`
	Args       []string `json:"positionalArgs"`
	WrappedBy  string   `json:"wrappedBy,omitempty"`
	FromPipe   bool     `json:"fromPipe"`
	Background bool     `json:"background"`
}

// shellParsers reuses bash parsers; Parse resets a parser's state.
var shellParsers = sync.Pool{New: func() any { return syntax.NewParser(syntax.Variant(syntax.LangBash)) }}

// ShellFacts is the structured form of a shell command line.
type ShellFacts struct {
	// depth counts nested wrappers and command strings (sh -c, watch,
	// env, sudo ...) to bound recursion.
	depth              int
	Commands           []Command `json:"commands"`
	Programs           []string  `json:"programs"`
	HasSubshell        bool      `json:"hasSubshell"`
	HasPipe            bool      `json:"hasPipe"`
	HasRedirect        bool      `json:"hasRedirect"`
	HasBackground      bool      `json:"hasBackground"`
	HasEnvOverride     bool      `json:"hasEnvOverride"`
	HasChainOp         bool      `json:"hasChainOp"`
	HasGlob            bool      `json:"hasGlob"`
	HasInterpreter     bool      `json:"hasInterpreter"`
	PipesToInterpreter bool      `json:"pipesToInterpreter"`
	RedirectTargets    []string  `json:"redirectTargets"`
}

// Programs that run another program given as an argument.
var wrappers = map[string]bool{
	"sudo": true, "doas": true, "env": true, "command": true, "nohup": true, "nice": true, "ionice": true,
	"timeout": true, "xargs": true, "busybox": true, "stdbuf": true, "time": true, "setsid": true,
	"chrt": true, "taskset": true, "watch": true, "flock": true, "chroot": true, "unshare": true,
	"nsenter": true, "runuser": true, "setpriv": true, "prlimit": true, "strace": true, "ltrace": true,
	"unbuffer": true, "caffeinate": true,
}

// wrapperValueFlags are the options of each wrapper that take the next word
// as their value. Missing one would let that value pose as the program.
var wrapperValueFlags = map[string][]string{
	"sudo": {"-u", "-g", "-C", "-D", "-r", "-t", "-h", "-p", "-U", "-T", "-R",
		"--user", "--group", "--close-from", "--chdir", "--role", "--type", "--host", "--prompt", "--other-user",
		"--command-timeout", "--chroot"},
	"doas":    {"-u", "-C"},
	"env":     {"-u", "-C", "-S", "--unset", "--chdir", "--split-string"},
	"timeout": {"-s", "-k", "--signal", "--kill-after"},
	"nice":    {"-n", "--adjustment"},
	"ionice":  {"-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid"},
	"stdbuf":  {"-i", "-o", "-e", "--input", "--output", "--error"},
	"xargs": {"-I", "-n", "-P", "-d", "-L", "-l", "-s", "-E", "-e", "-a", "--arg-file", "--delimiter",
		"--max-args", "--max-procs", "--max-lines", "--max-chars", "--eof", "--process-slot-var"},
	"watch":   {"-n", "--interval", "-q", "--equexit"},
	"taskset": {"-c", "--cpu-list"},
	"chrt":    {"-p", "--pid", "-T", "-P", "-D", "--sched-runtime", "--sched-period", "--sched-deadline"},
	"flock":   {"-w", "--timeout", "-E", "--conflict-exit-code", "-c", "--command"},
	"chroot":  {"--userspec", "--groups"},
	"unshare": {
		"--map-user", "--map-group", "--setgroups", "--propagation", "-S", "-G",
		"--setuid", "--setgid", "--wd", "-w", "--root", "-R",
	},
	"nsenter": {"-t", "--target", "-S", "-G", "--setuid", "--setgid", "-r", "--root", "-w", "--wd"},
	"su":      {"-c", "-s", "-g", "-G", "-w", "--command", "--shell", "--group", "--supp-group", "--whitelist-environment"},
	"runuser": {"-u", "--user", "-g", "--group", "-G", "--supp-group", "-c", "--command", "-s", "--shell"},
	"setpriv": {
		"--reuid", "--regid", "--groups", "--inh-caps", "--ambient-caps",
		"--bounding-set", "--securebits", "--selinux-label", "--apparmor-profile",
	},
	"prlimit": {"-p", "--pid"},
	"strace":  {"-e", "-o", "-p", "-s", "-u", "-a", "-b", "-E", "-I", "-O", "-S", "-X", "-P"},
	"ltrace":  {"-e", "-o", "-p", "-s", "-u", "-a", "-n", "-l", "-A", "-D", "-F"},
}

// wrapperLeadingPositionals counts the positional words a wrapper takes
// before the program: timeout's duration, chrt's priority, taskset's mask,
// flock's lock file, chroot's new root.
var wrapperLeadingPositionals = map[string]int{
	"timeout": 1, "chrt": 1, "taskset": 1, "flock": 1, "chroot": 1,
}

// wrapperCommandStrings are wrappers whose options carry a whole command
// line as one string, run by a shell: the string is parsed as shell too.
var wrapperCommandStrings = map[string][]string{
	"env":     {"-S", "--split-string"},
	"flock":   {"-c", "--command"},
	"runuser": {"-c", "--command"},
	"su":      {"-c", "--command"},
}

// Programs that interpret code passed on stdin or as an argument.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "mksh": true, "fish": true, "csh": true,
	"tcsh": true, "ash": true, "busybox": true, "su": true,
	"python": true, "pypy": true, "ipython": true, "perl": true, "ruby": true, "irb": true, "node": true,
	"nodejs": true, "deno": true, "bun": true, "php": true, "lua": true, "luajit": true, "tclsh": true,
	"wish": true, "rscript": true, "julia": true, "pwsh": true, "powershell": true, "osascript": true,
	"awk": true, "gawk": true, "mawk": true, "nawk": true, "busybox-awk": true, "jshell": true, "groovy": true,
}

// interpreter reports whether program interprets code, also for versioned
// binaries such as python3.12, ruby3.2 or perl5.38.
func interpreter(program string) bool {
	name := strings.ToLower(program)
	if interpreters[name] {
		return true
	}
	base := strings.TrimRight(name, "0123456789.-")
	return base != name && interpreters[base]
}

// Builtins that evaluate strings as code or change the shell itself.
var forbiddenBuiltins = map[string]bool{
	"eval": true, "exec": true, "source": true, ".": true, "alias": true, "trap": true, "builtin": true,
	"enable": true, "declare": true, "typeset": true, "export": true, "set": true, "unset": true, "shopt": true,
}

// Parser bounds: inputs and nesting past these are refused rather than
// parsed, so a crafted argument cannot make canonicalization expensive.
const (
	MaxCanonicalInputBytes = 64 << 10
	maxShellDepth          = 8
)

// Shell parses a POSIX/Bash command line into facts.
func Shell(source string) (ShellFacts, error) { return shellAt(source, 0) }

func shellAt(source string, depth int) (ShellFacts, error) {
	facts := ShellFacts{Commands: []Command{}, Programs: []string{}, RedirectTargets: []string{}, depth: depth}
	if len(source) > MaxCanonicalInputBytes {
		return facts, illegal("command longer than %d bytes", MaxCanonicalInputBytes)
	}
	if depth > maxShellDepth {
		return facts, illegal("commands nested deeper than %d levels", maxShellDepth)
	}
	if strings.TrimSpace(source) == "" {
		return facts, illegal("empty command")
	}
	if strings.ContainsAny(source, "\x00") {
		return facts, illegal("command contains NUL bytes")
	}
	p := shellParsers.Get().(*syntax.Parser)
	file, err := p.Parse(strings.NewReader(source), "")
	shellParsers.Put(p)
	if err != nil {
		return facts, illegal("command does not parse: %v", err)
	}
	if len(file.Stmts) > 1 {
		facts.HasChainOp = true
	}
	for _, stmt := range file.Stmts {
		if err := facts.statement(stmt, false); err != nil {
			return facts, err
		}
	}
	if len(facts.Commands) == 0 {
		return facts, illegal("no command found")
	}
	for _, c := range facts.Commands {
		if !slices.Contains(facts.Programs, c.Program) {
			facts.Programs = append(facts.Programs, c.Program)
		}
	}
	slices.Sort(facts.Programs)
	return facts, nil
}

func (f *ShellFacts) statement(stmt *syntax.Stmt, fromPipe bool) error {
	if stmt.Coprocess || stmt.Disown {
		return illegal("coprocesses are not allowed")
	}
	if stmt.Background {
		f.HasBackground = true
	}
	for _, redirect := range stmt.Redirs {
		f.HasRedirect = true
		if redirect.Hdoc != nil {
			return illegal("here-documents are not allowed")
		}
		if redirect.Word != nil {
			target, err := literal(redirect.Word, f)
			if err != nil {
				return err
			}
			f.RedirectTargets = append(f.RedirectTargets, normalizePath(target))
		}
	}
	switch cmd := stmt.Cmd.(type) {
	case nil:
		return nil
	case *syntax.CallExpr:
		return f.call(cmd, fromPipe, stmt.Background)
	case *syntax.BinaryCmd:
		switch cmd.Op {
		case syntax.Pipe, syntax.PipeAll:
			f.HasPipe = true
			if err := f.statement(cmd.X, fromPipe); err != nil {
				return err
			}
			return f.statement(cmd.Y, true)
		default:
			f.HasChainOp = true
			if err := f.statement(cmd.X, fromPipe); err != nil {
				return err
			}
			return f.statement(cmd.Y, fromPipe)
		}
	case *syntax.Subshell:
		f.HasSubshell = true
		for _, inner := range cmd.Stmts {
			if err := f.statement(inner, fromPipe); err != nil {
				return err
			}
		}
		return nil
	case *syntax.Block:
		f.HasSubshell = true
		for _, inner := range cmd.Stmts {
			if err := f.statement(inner, fromPipe); err != nil {
				return err
			}
		}
		return nil
	case *syntax.FuncDecl:
		return illegal("function declarations are not allowed")
	default:
		return illegal("compound command %T is not allowed", cmd)
	}
}

func (f *ShellFacts) call(call *syntax.CallExpr, fromPipe, background bool) error {
	if len(call.Assigns) > 0 {
		f.HasEnvOverride = true
		for _, assign := range call.Assigns {
			if assign.Value != nil {
				if _, err := literal(assign.Value, f); err != nil {
					return err
				}
			}
			if assign.Array != nil || assign.Index != nil {
				return illegal("array assignments are not allowed")
			}
		}
	}
	words := make([]string, 0, len(call.Args))
	for _, word := range call.Args {
		value, err := literal(word, f)
		if err != nil {
			return err
		}
		words = append(words, value)
	}
	if len(words) == 0 {
		return nil
	}
	return f.command(words, fromPipe, background, "")
}

func (f *ShellFacts) command(words []string, fromPipe, background bool, wrappedBy string) error {
	f.depth++
	defer func() { f.depth-- }()
	if f.depth > maxShellDepth+1 {
		return illegal("commands nested deeper than %d levels", maxShellDepth)
	}
	program := path.Base(words[0])
	if program == "" || program == "." && words[0] != "." {
		return illegal("invalid program %q", words[0])
	}
	if forbiddenBuiltins[program] || forbiddenBuiltins[words[0]] {
		return illegal("builtin %q is not allowed", words[0])
	}
	cmd := Command{
		Program:    program,
		Path:       words[0],
		Flags:      []string{},
		LongFlags:  []string{},
		Args:       []string{},
		WrappedBy:  wrappedBy,
		FromPipe:   fromPipe,
		Background: background,
	}
	rest := words[1:]
	endOfFlags := false
	for _, arg := range rest {
		switch {
		case endOfFlags || arg == "-" || !strings.HasPrefix(arg, "-"):
			cmd.Args = append(cmd.Args, arg)
		case arg == "--":
			endOfFlags = true
		case strings.HasPrefix(arg, "--"):
			name, _, _ := strings.Cut(arg[2:], "=")
			cmd.LongFlags = appendUnique(cmd.LongFlags, name)
		default:
			for _, r := range arg[1:] {
				cmd.Flags = appendUnique(cmd.Flags, string(r))
			}
		}
	}
	slices.Sort(cmd.Flags)
	slices.Sort(cmd.LongFlags)
	f.Commands = append(f.Commands, cmd)
	if interpreter(program) {
		f.HasInterpreter = true
		if fromPipe {
			f.PipesToInterpreter = true
		}
	}
	if script, ok := commandString(program, rest); ok {
		inner, err := shellAt(script, f.depth)
		if err != nil {
			return err
		}
		f.HasInterpreter = true
		f.mergeInner(inner, fromPipe, background, program)
	}
	if program == "watch" && !watchExec(rest) {
		// watch hands its words to sh -c as one command line.
		if inner := innerCommand(program, rest); len(inner) > 0 {
			nested, err := shellAt(strings.Join(inner, " "), f.depth)
			if err != nil {
				return err
			}
			f.mergeInner(nested, fromPipe, background, program)
			return nil
		}
	}
	if wrappers[program] {
		if program == "env" && envSetsOverride(rest) {
			f.HasEnvOverride = true
		}
		inner := innerCommand(program, rest)
		if len(inner) > 0 {
			return f.command(inner, fromPipe, background, program)
		}
	}
	return nil
}

// mergeInner adds the facts of a command line nested in a wrapper.
func (f *ShellFacts) mergeInner(inner ShellFacts, fromPipe, background bool, wrapper string) {
	for _, c := range inner.Commands {
		if c.WrappedBy == "" {
			c.WrappedBy = wrapper
		}
		c.FromPipe, c.Background = c.FromPipe || fromPipe, c.Background || background
		f.Commands = append(f.Commands, c)
	}
	f.HasSubshell = f.HasSubshell || inner.HasSubshell
	f.HasPipe = f.HasPipe || inner.HasPipe
	f.HasRedirect = f.HasRedirect || inner.HasRedirect
	f.HasBackground = f.HasBackground || inner.HasBackground
	f.HasEnvOverride = f.HasEnvOverride || inner.HasEnvOverride
	f.HasChainOp = f.HasChainOp || inner.HasChainOp
	f.HasGlob = f.HasGlob || inner.HasGlob
	f.HasInterpreter = f.HasInterpreter || inner.HasInterpreter
	f.PipesToInterpreter = f.PipesToInterpreter || inner.PipesToInterpreter
	f.RedirectTargets = append(f.RedirectTargets, inner.RedirectTargets...)
}

// commandString returns the command line a wrapper option carries as one
// string (env -S, flock -c, su -c, runuser -c).
func commandString(program string, args []string) (string, bool) {
	flags := wrapperCommandStrings[program]
	if len(flags) == 0 {
		return "", false
	}
	valueFlags := wrapperValueFlags[program]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || program == "env" && !strings.HasPrefix(arg, "-") && !strings.Contains(arg, "=") {
			break
		}
		flag, inlineValue, inline := wrapperOption(arg, valueFlags)
		if !slices.Contains(valueFlags, flag) {
			continue
		}
		if slices.Contains(flags, flag) {
			if inline {
				return inlineValue, true
			}
			if i+1 < len(args) {
				return args[i+1], true
			}
		}
		if !inline {
			i++
		}
	}
	return "", false
}

func wrapperOption(arg string, valueFlags []string) (flag, inlineValue string, inline bool) {
	if strings.HasPrefix(arg, "--") {
		return strings.Cut(arg, "=")
	}
	if len(arg) > 1 && arg[0] == '-' {
		for i := 1; i < len(arg); i++ {
			flag = "-" + arg[i:i+1]
			if slices.Contains(valueFlags, flag) {
				return flag, arg[i+1:], i+1 < len(arg)
			}
		}
	}
	return "", "", false
}

func watchExec(args []string) bool {
	flags := wrapperValueFlags["watch"]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || arg == "-" || !strings.HasPrefix(arg, "-") {
			break
		}
		if arg == "--exec" {
			return true
		}
		if !strings.HasPrefix(arg, "--") {
			for j := 1; j < len(arg); j++ {
				if arg[j] == 'x' {
					return true
				}
				if slices.Contains(flags, "-"+arg[j:j+1]) {
					break
				}
			}
		}
		if hasValueFlag(arg, flags) {
			i++
		}
	}
	return false
}

// innerCommand finds the program a wrapper would run: it skips the
// wrapper's options (and their separate values), env assignments and the
// positional words the wrapper itself consumes.
func innerCommand(wrapper string, args []string) []string {
	positionals := wrapperLeadingPositionals[wrapper]
	valueFlags := wrapperValueFlags[wrapper]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			args = args[i+1:]
			for positionals > 0 && len(args) > 0 {
				args, positionals = args[1:], positionals-1
			}
			return args
		case strings.HasPrefix(arg, "-") && arg != "-":
			if hasValueFlag(arg, valueFlags) {
				i++
			}
		case wrapper == "env" && strings.Contains(arg, "="):
		case positionals > 0:
			positionals--
		default:
			return args[i:]
		}
	}
	return nil
}

func envSetsOverride(args []string) bool {
	valueFlags := wrapperValueFlags["env"]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--" || arg == "-":
			return false
		case arg == "--ignore-environment" || arg == "--unset" || strings.HasPrefix(arg, "--unset="):
			return true
		case strings.HasPrefix(arg, "--"):
			if hasValueFlag(arg, valueFlags) {
				i++
			}
		case strings.HasPrefix(arg, "-"):
			for j := 1; j < len(arg); j++ {
				if arg[j] == 'i' || arg[j] == 'u' {
					return true
				}
				if slices.Contains(valueFlags, "-"+arg[j:j+1]) {
					break
				}
			}
			if hasValueFlag(arg, valueFlags) {
				i++
			}
		case strings.Contains(arg, "="):
			return true
		default:
			return false
		}
	}
	return false
}

func hasValueFlag(arg string, valueFlags []string) bool {
	if slices.Contains(valueFlags, arg) {
		return true
	}
	if strings.HasPrefix(arg, "--") || len(arg) <= 2 || strings.Contains(arg, "=") {
		return false
	}
	short := arg[1:]
	for i := 0; i < len(short); i++ {
		if slices.Contains(valueFlags, "-"+short[i:i+1]) {
			return i == len(short)-1
		}
	}
	return false
}

func appendUnique(list []string, value string) []string {
	if slices.Contains(list, value) {
		return list
	}
	return append(list, value)
}

// literal resolves a word made only of literal parts. Quote splitting such as
// r”m or "r"m resolves to rm; every expansion is rejected.
func literal(word *syntax.Word, f *ShellFacts) (string, error) {
	var b strings.Builder
	// shape is the word as Bash sees it for brace expansion: unquoted text
	// as written, quoted text masked, so {a,"b"} is caught across parts.
	var shape strings.Builder
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[") {
				f.HasGlob = true
			}
			shape.WriteString(maskEscapes(p.Value))
			b.WriteString(unescape(p.Value, false))
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", illegal("ANSI-C quoting ($'...') is not allowed")
			}
			shape.WriteString(strings.Repeat("q", len(p.Value)+1))
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return "", illegal("locale quoting ($\"...\") is not allowed")
			}
			shape.WriteByte('q')
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return "", expansion(inner)
				}
				shape.WriteString(strings.Repeat("q", len(lit.Value)))
				b.WriteString(unescape(lit.Value, true))
			}
		default:
			return "", expansion(part)
		}
	}
	if braceExpansion(shape.String()) {
		return "", illegal("brace expansion is not allowed")
	}
	return b.String(), nil
}

// maskEscapes hides backslash-escaped characters, which Bash never treats
// as brace syntax.
func maskEscapes(value string) string {
	if !strings.Contains(value, `\`) {
		return value
	}
	out := []byte(value)
	for i := 0; i < len(out)-1; i++ {
		if out[i] == '\\' {
			out[i], out[i+1] = 'q', 'q'
			i++
		}
	}
	return string(out)
}

func expansion(part syntax.WordPart) error {
	switch part.(type) {
	case *syntax.ParamExp:
		return illegal("variable expansion is not allowed")
	case *syntax.CmdSubst:
		return illegal("command substitution is not allowed")
	case *syntax.ArithmExp:
		return illegal("arithmetic expansion is not allowed")
	case *syntax.ProcSubst:
		return illegal("process substitution is not allowed")
	case *syntax.BraceExp:
		return illegal("brace expansion is not allowed")
	case *syntax.ExtGlob:
		return illegal("extended globs are not allowed")
	}
	return illegal("unsupported word part %T", part)
}

// unescape removes shell backslash escapes. Inside double quotes only \" \\ \$ and \` are escapes.
func unescape(value string, quoted bool) string {
	if !strings.Contains(value, `\`) {
		return value
	}
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c != '\\' || i+1 >= len(value) {
			if c != '\\' {
				b.WriteByte(c)
			}
			continue
		}
		next := value[i+1]
		if quoted && !strings.ContainsRune("\"\\$`\n", rune(next)) {
			b.WriteByte(c)
			continue
		}
		if next != '\n' {
			b.WriteByte(next)
		}
		i++
	}
	return b.String()
}

// braceExpansion reports an unquoted {a,b} or {1..9} form anywhere in the
// word, which Bash expands into several words.
func braceExpansion(value string) bool {
	for open := 0; open < len(value); open++ {
		if value[open] != '{' {
			continue
		}
		depth := 0
		for i := open; i < len(value); i++ {
			switch value[i] {
			case '{':
				depth++
			case '}':
				depth--
			case ',':
				if depth == 1 {
					return true
				}
			case '.':
				if depth == 1 && i+1 < len(value) && value[i+1] == '.' {
					return true
				}
			}
			if depth == 0 {
				break
			}
		}
	}
	return false
}

// normalizePath cleans a redirect target, so //etc/passwd and
// /tmp/../etc/passwd reach policy as /etc/passwd. File descriptor targets
// (&1) stay as written.
func normalizePath(target string) string {
	if target == "" || strings.HasPrefix(target, "&") {
		return target
	}
	return path.Clean(target)
}
