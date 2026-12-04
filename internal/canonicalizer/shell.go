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

// ShellFacts is the structured form of a shell command line.
type ShellFacts struct {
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
	"chrt": true, "taskset": true, "watch": true,
}

// Programs that interpret code passed on stdin or as an argument.
var interpreters = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "csh": true, "tcsh": true,
	"python": true, "python2": true, "python3": true, "perl": true, "ruby": true, "node": true,
	"php": true, "lua": true, "awk": true, "gawk": true,
}

// Builtins that evaluate strings as code or change the shell itself.
var forbiddenBuiltins = map[string]bool{
	"eval": true, "exec": true, "source": true, ".": true, "alias": true, "trap": true, "builtin": true,
	"enable": true, "declare": true, "typeset": true, "export": true, "set": true, "unset": true, "shopt": true,
}

// Shell parses a POSIX/Bash command line into facts.
func Shell(source string) (ShellFacts, error) {
	facts := ShellFacts{Commands: []Command{}, Programs: []string{}, RedirectTargets: []string{}}
	if strings.TrimSpace(source) == "" {
		return facts, illegal("empty command")
	}
	if strings.ContainsAny(source, "\x00") {
		return facts, illegal("command contains NUL bytes")
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(source), "")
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
			f.RedirectTargets = append(f.RedirectTargets, target)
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
	if interpreters[program] {
		f.HasInterpreter = true
		if fromPipe {
			f.PipesToInterpreter = true
		}
	}
	if wrappers[program] {
		inner := innerCommand(program, rest)
		if len(inner) > 0 {
			return f.command(inner, fromPipe, background, program)
		}
	}
	return nil
}

// innerCommand finds the program a wrapper would run.
func innerCommand(wrapper string, args []string) []string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return args[i+1:]
		case strings.HasPrefix(arg, "-"):
			// Wrapper options that take a separate value.
			if (wrapper == "sudo" && slices.Contains([]string{"-u", "-g", "-C", "-D", "-r", "-t"}, arg)) ||
				(wrapper == "timeout" && slices.Contains([]string{"-s", "-k", "--signal", "--kill-after"}, arg)) ||
				(wrapper == "nice" && arg == "-n") ||
				(wrapper == "xargs" && slices.Contains([]string{"-I", "-n", "-P", "-d", "-L", "-s", "-E"}, arg)) ||
				(wrapper == "watch" && slices.Contains([]string{"-n", "-d"}, arg)) ||
				(wrapper == "taskset" && arg == "-c") || (wrapper == "chrt" && arg == "-p") {
				i++
			}
		case wrapper == "env" && strings.Contains(arg, "="):
		case wrapper == "timeout" && i == firstPositional(args):
			// duration
		case (wrapper == "chrt" || wrapper == "taskset") && i == firstPositional(args):
			// priority or CPU mask
		default:
			return args[i:]
		}
	}
	return nil
}

func firstPositional(args []string) int {
	for i, arg := range args {
		if !strings.HasPrefix(arg, "-") {
			return i
		}
	}
	return -1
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
	for _, part := range word.Parts {
		switch p := part.(type) {
		case *syntax.Lit:
			if strings.ContainsAny(p.Value, "*?[") {
				f.HasGlob = true
			}
			if braceExpansion(p.Value) {
				return "", illegal("brace expansion is not allowed")
			}
			b.WriteString(unescape(p.Value, false))
		case *syntax.SglQuoted:
			if p.Dollar {
				return "", illegal("ANSI-C quoting ($'...') is not allowed")
			}
			b.WriteString(p.Value)
		case *syntax.DblQuoted:
			if p.Dollar {
				return "", illegal("locale quoting ($\"...\") is not allowed")
			}
			for _, inner := range p.Parts {
				lit, ok := inner.(*syntax.Lit)
				if !ok {
					return "", expansion(inner)
				}
				b.WriteString(unescape(lit.Value, true))
			}
		default:
			return "", expansion(part)
		}
	}
	return b.String(), nil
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

// braceExpansion reports an unquoted {a,b} or {1..9} form, which Bash expands
// into several words.
func braceExpansion(value string) bool {
	open := strings.IndexByte(value, '{')
	if open < 0 {
		return false
	}
	closing := strings.IndexByte(value[open:], '}')
	if closing < 0 {
		return false
	}
	inner := value[open+1 : open+closing]
	return strings.Contains(inner, ",") || strings.Contains(inner, "..")
}
