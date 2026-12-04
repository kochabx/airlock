package app

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"airlock/internal/accounts"
	"airlock/internal/approval"
	"airlock/internal/broker"
	"airlock/internal/connector"
	"airlock/internal/controlplane"
	"airlock/internal/egress"
	"airlock/internal/exports"
	"airlock/internal/policy"
	"airlock/internal/secrets"

	"github.com/redis/go-redis/v9"
)

// Check statuses. Only fail makes check exit non-zero.
const (
	checkOK   = "ok"
	checkWarn = "warn"
	checkFail = "fail"
	checkSkip = "skip"
)

// Finding is one check finding. Hint says how to fix a warn or fail.
type Finding struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
	Hint   string `json:"hint,omitempty"`
}

// Report is the result of `airlock check`.
type Report struct {
	OK     bool      `json:"ok"`
	Checks []Finding `json:"checks"`
}

type checker struct {
	cfg    controlplane.Config
	checks []Finding
	dial   time.Duration
}

func (d *checker) add(name, status, detail, hint string) {
	d.checks = append(d.checks, Finding{Name: name, Status: status, Detail: detail, Hint: hint})
}

func (d *checker) result(name string, err error, okDetail, hint string) {
	if err != nil {
		d.add(name, checkFail, err.Error(), hint)
		return
	}
	d.add(name, checkOK, okDetail, "")
}

// Check runs every pre-flight check against the configuration at path.
// It never stops at the first failure, so one run lists every problem.
func Check(ctx context.Context, path string) Report {
	d := &checker{dial: shortTimeout}
	cfg, err := controlplane.Load(path)
	if err != nil {
		hint := "Fix the configuration; keys are camelCase and unknown keys are rejected."
		d.add("config", checkFail, err.Error(), hint)
		return d.report()
	}
	d.cfg = cfg
	d.add(
		"config",
		checkOK,
		fmt.Sprintf("%s (%d upstreams, %d tools, %d rules)", path, len(cfg.Upstreams), len(cfg.Tools), len(cfg.Rules)),
		"",
	)
	d.environment()
	d.files()
	d.transport()
	d.credentials(ctx)
	d.policy(ctx)
	d.servers(ctx)
	d.state(ctx)
	return d.report()
}

func (d *checker) report() Report {
	r := Report{OK: true, Checks: d.checks}
	for _, c := range d.checks {
		if c.Status == checkFail {
			r.OK = false
		}
	}
	return r
}

// environment checks that every variable the configuration names is set.
func (d *checker) environment() {
	cfg := d.cfg
	vars := map[string]string{
		cfg.Console.SessionKey.Env(): "console.sessionKey",
		cfg.Approval.DSN.Env():       "approval.dsn",
	}
	if cfg.Metrics != nil {
		vars[cfg.Metrics.Token.Env()] = "metrics.token"
	}
	if cfg.Redis != nil {
		vars[cfg.Redis.Password.Env()] = "redis.password"
	}
	if cfg.Audit.ClickHouse != nil {
		vars[cfg.Audit.ClickHouse.Password.Env()] = "audit.clickhouse.password"
	}
	if cfg.Secrets.Vault != nil {
		vars[cfg.Secrets.Vault.Token.Env()] = "secrets.vault.token"
	}
	for _, n := range cfg.Approval.Notify {
		vars[n.URL.Env()] = "approval.notify." + n.Type + ".url"
		vars[n.Secret.Env()] = "approval.notify." + n.Type + ".secret"
	}
	vars[cfg.Approval.EncryptionKey.Env()] = "approval.encryptionKey"
	if l := cfg.Approval.Lark; l != nil {
		vars[l.AppID.Env()], vars[l.AppSecret.Env()] = "approval.lark.appId", "approval.lark.appSecret"
	}
	for name, b := range cfg.Upstreams {
		vars[b.Secret.Env()] = "upstreams." + name + ".secret"
	}
	for alias, name := range cfg.Secrets.Env {
		vars[name] = "secrets.env." + alias
	}
	delete(vars, "")
	if cfg.Approval.Store != controlplane.StorePostgres {
		delete(vars, cfg.Approval.DSN.Env())
	}
	if len(vars) == 0 {
		d.add("env", checkSkip, "no environment variables referenced", "")
		return
	}
	var missing []string
	for _, name := range slices.Sorted(maps.Keys(vars)) {
		if os.Getenv(name) == "" {
			missing = append(missing, name+" ("+vars[name]+")")
		}
	}
	if len(missing) > 0 {
		d.add(
			"env",
			checkFail,
			"not set: "+strings.Join(missing, ", "),
			"Export these variables (or mount them from a Secret) before starting the gateway.",
		)
		return
	}
	d.add("env", checkOK, fmt.Sprintf("%d variables set", len(vars)), "")
}

// files checks that inputs are readable and outputs are writable.
func (d *checker) files() {
	cfg := d.cfg
	base := filepath.Dir(cfg.Path)
	resolve := func(p string) string {
		if p == "" || filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(base, p)
	}
	read := map[string]string{"assetsFile": cfg.AssetsFile, "policy.publicKeyFile": cfg.Policy.PublicKeyFile,
		"policy.mldsaPublicKeyFile": cfg.Policy.MLDSAPublicKeyFile, "audit.forensicsPublicKeyFile": cfg.Audit.ForensicsPublicKeyFile}
	if cfg.TLS != nil {
		read["tls.certFile"], read["tls.keyFile"], read["tls.clientCaFile"] = cfg.TLS.CertFile, cfg.TLS.KeyFile, cfg.TLS.ClientCAFile
	}
	if cfg.Secrets.Vault != nil {
		read["secrets.vault.caFile"] = cfg.Secrets.Vault.CAFile
	}
	for name, b := range cfg.Upstreams {
		prefix := "upstreams." + name
		read[prefix+".caFile"], read[prefix+".certFile"], read[prefix+".keyFile"] = b.CAFile, b.CertFile, b.KeyFile
	}
	if r := cfg.Redis; r != nil {
		read["redis.caFile"], read["redis.certFile"], read["redis.keyFile"] = r.CAFile, r.CertFile, r.KeyFile
	}
	for _, key := range slices.Sorted(maps.Keys(read)) {
		p := resolve(read[key])
		if p == "" {
			continue
		}
		f, err := os.Open(p)
		if err == nil {
			f.Close()
		}
		d.result(
			"file "+key,
			err,
			p,
			"Create the file or fix the path; relative paths resolve against the config directory.",
		)
	}
	write := map[string]string{
		"audit.file":          cfg.Audit.File,
		"logFile":             resolve(cfg.LogFile),
		"audit.forensicsFile": resolve(cfg.Audit.ForensicsFile),
	}
	if cfg.Approval.Store == controlplane.StoreSQLite {
		write["approval.path"] = resolve(cfg.Approval.Path)
	}
	for _, key := range slices.Sorted(maps.Keys(write)) {
		if p := write[key]; p != "" {
			dir := filepath.Dir(p)
			if key == "approval.path" {
				dir = existingAncestor(dir) // the gateway creates the state directory
			}
			d.result(
				"path "+key,
				writableDir(dir),
				p,
				"Create the directory and give the gateway user write access.",
			)
		}
	}
	if fr := cfg.Audit.FlightRecorder; fr != nil {
		dir := resolve(fr.Directory)
		d.result(
			"path audit.flightRecorder",
			writableDir(dir),
			dir,
			"Create the directory and give the gateway user write access.",
		)
	}
}

// transport warns about plaintext HTTP to servers on other hosts: tool
// arguments and results cross the network unencrypted. Loopback servers
// (a sidecar in the same pod) are fine.
func (d *checker) transport() {
	for _, name := range slices.Sorted(maps.Keys(d.cfg.Upstreams)) {
		s := d.cfg.Upstreams[name]
		if s.Transport != broker.TransportHTTP {
			continue
		}
		endpoint, err := url.Parse(s.Endpoint)
		if err != nil || endpoint.Scheme != "http" || controlplane.Loopback(endpoint.Hostname()) {
			continue
		}
		d.add(
			"transport "+name,
			checkWarn,
			"plaintext http to "+endpoint.Host,
			"Use https (with certFile/keyFile for mTLS), or front the server with the mTLS sidecar in deploy/mtls-sidecar; tls.requireDownstreamTls turns this into a load error.",
		)
	}
	d.managementPlane()
	if r := d.cfg.Redis; r != nil && !r.TLS {
		if host, _, _ := net.SplitHostPort(r.Address); !controlplane.Loopback(host) {
			d.add(
				"transport redis",
				checkWarn,
				"plaintext connection to "+r.Address,
				"Set redis.tls (and caFile/certFile/keyFile for mTLS).",
			)
		}
	}
}

// managementPlane warns when review, admin or console routes share the
// agent-facing port of a production or network-exposed HTTP gateway.
func (d *checker) managementPlane() {
	cfg := d.cfg
	if cfg.Listen == "" || cfg.AdminListen != "" {
		return
	}
	host, _, _ := net.SplitHostPort(cfg.Listen)
	production := strings.EqualFold(cfg.Environment, "production") || !controlplane.Loopback(host)
	if !production {
		return
	}
	d.add(
		"management plane",
		checkWarn,
		"/admin, /approvals, /grants, /account and /ui share the agent port "+cfg.Listen,
		"Set adminListen (e.g. 0.0.0.0:9443 with TLS, or 127.0.0.1:8081) so agents cannot reach management routes; also applies to serve --ui.",
	)
}

// writableDir proves dir accepts new files without touching existing ones.
func writableDir(dir string) error {
	f, err := os.CreateTemp(dir, ".airlock-check-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// existingAncestor is dir, or its nearest parent that exists.
func existingAncestor(dir string) string {
	for {
		if _, err := os.Stat(dir); err == nil || filepath.Dir(dir) == dir {
			return dir
		}
		dir = filepath.Dir(dir)
	}
}

// credentials issues and releases every secret reference once.
func (d *checker) credentials(ctx context.Context) {
	cfg := d.cfg
	refs := map[string]bool{}
	for _, b := range cfg.Upstreams {
		if b.SecretRef != "" {
			refs[b.SecretRef] = true
		}
	}
	for _, r := range cfg.Rules {
		if r.SecretRef != "" {
			refs[r.SecretRef] = true
		}
	}
	if len(refs) == 0 && cfg.Secrets.Vault == nil {
		d.add("credentials", checkSkip, "no secret references", "")
		return
	}
	b := &secrets.Broker{Env: cfg.Secrets.Env, Exec: cfg.Secrets.Exec}
	oauth, err := oauthCredentials(
		cfg.Secrets.OAuth,
		func(s controlplane.SecretString) (string, error) { return s.RevealOrEmpty(), nil },
	)
	if err != nil {
		d.add("credentials oauth", checkFail, err.Error(), "Check secrets.oauth caFile paths.")
	}
	b.OAuth = oauth
	if v := cfg.Secrets.Vault; v != nil {
		vault, err := secrets.NewVault(v.Address, v.Token.RevealOrEmpty(), v.CAFile)
		if err != nil {
			d.add("credentials vault", checkFail, err.Error(), "Check secrets.vault.caFile.")
			return
		}
		b.Vault = vault
	}
	who := broker.Principal{
		Subject: cfg.Principal, Agent: cfg.Agent, Environment: cfg.Environment, AllowedEnvs: []string{cfg.Environment},
	}
	for _, ref := range slices.Sorted(maps.Keys(refs)) {
		lctx, cancel := context.WithTimeout(ctx, checkLeaseTimeout)
		lease, err := b.Lease(lctx, who, ref)
		if err == nil {
			err = lease.Release(lctx)
		}
		cancel()
		hint := "Check the variable, helper command or Vault path and the gateway's permissions."
		switch {
		case strings.HasPrefix(ref, "exec:"):
			hint = "Run the helper by hand as the gateway user; it must print {\"value\": ...} or {\"values\": {...}}."
		case strings.HasPrefix(ref, "vault"):
			hint = "Check secrets.vault.address, the token's policy and that the path or role exists."
		case strings.HasPrefix(ref, "oauth:"):
			hint = "Check secrets.oauth tokenUrl, the client registration, audience/scope and the subject token file."
		}
		d.result("credentials "+ref, err, "issued and released", hint)
	}
}

// policy compiles the configured policy and runs its *_test.rego suite.
func (d *checker) policy(ctx context.Context) {
	cfg := d.cfg
	applied, _, err := ApplyPlugins(cfg)
	if err != nil {
		d.add(
			"plugins",
			checkFail,
			err.Error(),
			"Run `airlock plugin list` and reinstall or disable the broken plugin.",
		)
		return
	}
	catalog, err := compileCatalog(applied)
	if err != nil {
		d.add("catalog", checkFail, err.Error(), "Fix the tool, resource or prompt definitions.")
		return
	}
	var names []string
	for _, kind := range []string{exports.KindTool, exports.KindResource, exports.KindPrompt} {
		for _, b := range catalog.Bindings(kind) {
			names = append(names, b.Meta.Name)
		}
	}
	dir := cfg.Policy.Directory
	switch {
	case dir == "" && cfg.Policy.BundleURL != "":
		d.add("policy", checkSkip, "bundle "+cfg.Policy.BundleURL+" is fetched and verified at startup", "")
		return
	case dir == "":
		_, err := policy.Compile(ctx, names, policy.Source{})
		d.result("policy", err, "built-in platform guardrails", "")
		return
	}
	src, err := policy.LoadDirectoryWith(dir, controlplane.Decode)
	if err == nil {
		_, err = policy.Compile(ctx, names, src)
	}
	d.result("policy compile", err, dir, "Run `opa check` on the policy directory and fix the reported module.")
	report, err := policy.RunTests(ctx, dir)
	switch {
	case err != nil && strings.Contains(err.Error(), "no policy tests"):
		d.add(
			"policy tests",
			checkWarn,
			"no *_test.rego files in "+dir,
			"Add policy tests; `airlock policy test` runs them in CI.",
		)
	case err != nil:
		d.add(
			"policy tests",
			checkFail,
			strings.TrimSpace(lastLine(report)+" "+err.Error()),
			"Run `airlock policy test "+dir+"` to see the failing cases.",
		)
	default:
		d.add("policy tests", checkOK, lastLine(report), "")
	}
}

func lastLine(s string) string {
	s = strings.TrimSpace(s)
	return s[strings.LastIndex(s, "\n")+1:]
}

// upstreamError picks one server's failure out of the joined Fingerprints error.
func upstreamError(err error, name string) string {
	if err == nil {
		return ""
	}
	prefix := "server " + name + ": "
	for line := range strings.Lines(err.Error()) {
		if rest, ok := strings.CutPrefix(strings.TrimRight(line, "\n"), prefix); ok {
			return rest
		}
	}
	return ""
}

// servers checks every MCP server end to end: connect, list tools and
// compare descriptor fingerprints with the configured pins.
func (d *checker) servers(ctx context.Context) {
	cfg := d.cfg
	if len(cfg.Upstreams) == 0 {
		return
	}
	pins, err := Fingerprints(ctx, cfg)
	byUpstream := map[string][]Pin{}
	for _, p := range pins {
		byUpstream[p.Upstream] = append(byUpstream[p.Upstream], p)
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Upstreams)) {
		got, ok := byUpstream[name]
		if failure := upstreamError(err, name); failure != "" {
			d.add(
				"upstream "+name,
				checkFail,
				failure,
				"Check that the upstream MCP server is running and reachable, and its credentials.",
			)
			continue
		}
		if !ok {
			// No tool routes here yet: still prove the server answers.
			d.result(
				"upstream "+name,
				connectOnly(ctx, cfg.Upstreams[name]),
				"connected; no tools route to this server",
				"Check that the upstream MCP server is running and reachable, and its credentials.",
			)
			continue
		}
		var missing, changed, unpinned []string
		for _, p := range got {
			switch {
			case p.SHA256 == "":
				missing = append(missing, p.Downstream)
			case p.Configured == "":
				unpinned = append(unpinned, p.Tool)
			case p.Configured != p.SHA256:
				changed = append(changed, p.Tool)
			}
		}
		switch {
		case len(missing) > 0:
			d.add(
				"upstream "+name,
				checkFail,
				"downstream tools missing: "+strings.Join(missing, ", "),
				"The server no longer offers these tools; update the tool definitions or rules.",
			)
		case len(changed) > 0:
			d.add(
				"upstream "+name,
				checkFail,
				"descriptor changed: "+strings.Join(changed, ", "),
				"Review the change with `airlock exports pin` and update schemaSha256, or `airlock exports sync` and review it (console or `airlock exports review`).",
			)
		case len(unpinned) > 0:
			d.add(
				"upstream "+name,
				checkWarn,
				fmt.Sprintf("connected; %d tools not pinned: %s", len(unpinned), strings.Join(unpinned, ", ")),
				"Pin descriptors with schemaSha256, or expose them with rules and review them.",
			)
		default:
			d.add("upstream "+name, checkOK, fmt.Sprintf("connected; %d tool fingerprints match", len(got)), "")
		}
	}
}

// connectOnly starts an MCP session and lists the server's tools.
func connectOnly(ctx context.Context, settings controlplane.Upstream) error {
	source := connector.NewMCP(upstreamSettings(settings))
	source.Scrub = egress.Processor{}.ScrubLine
	start, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	err := source.Start(start)
	if err == nil {
		_, err = source.ListTools(start)
	}
	_ = source.Stop()
	if tail, ok := source.Stderr(); ok && err != nil && len(tail.Lines) > 0 {
		lines := tail.Lines[max(0, len(tail.Lines)-3):]
		texts := make([]string, len(lines))
		for i, l := range lines {
			texts[i] = l.Line
		}
		err = fmt.Errorf("%w; stderr: %s", err, strings.Join(texts, " | "))
	}
	return err
}

// accounts reports whether the first administrator exists and whether
// TOTP keys are encrypted at rest.
func (d *checker) accounts(ctx context.Context, db *approval.SQL) {
	store, err := accounts.Open(ctx, db.DB(), db.Dialect(), nil)
	if err != nil {
		d.add("accounts", checkFail, err.Error(), "Check that the database user may create tables.")
		return
	}
	need, err := store.NeedsSetup(ctx)
	switch {
	case err != nil:
		d.add("accounts", checkFail, err.Error(), "Check the approval database.")
	case need:
		d.add(
			"accounts",
			checkWarn,
			"no administrator yet",
			"Start `airlock serve --ui`, copy the one-time setup token from the log and open /ui/ to create one.",
		)
	default:
		users, _ := store.List(ctx)
		d.add("accounts", checkOK, fmt.Sprintf("%d users", len(users)), "")
	}
	if d.cfg.Approval.EncryptionKey.IsZero() {
		d.add(
			"accounts totp",
			checkWarn,
			"TOTP keys are stored unencrypted",
			"Set approval.encryptionKey to seal TOTP keys (and plan documents) at rest.",
		)
	}
}

// state checks the plan store and Redis.
func (d *checker) state(ctx context.Context) {
	cfg := d.cfg
	sctx, cancel := context.WithTimeout(ctx, checkStoreTimeout)
	defer cancel()
	switch cfg.Approval.Store {
	case "", controlplane.StoreMemory:
		detail := "in-memory development mode: plans are lost on restart"
		if len(cfg.Rules) > 0 {
			detail += "; rule tools are exposed without review"
		}
		d.add("approval store", checkWarn, detail, "Use sqlite (the default) or postgres outside development.")
	case controlplane.StoreSQLite, controlplane.StorePostgres:
		driver, dsn := approval.DriverSQLite, cfg.Approval.Path
		if cfg.Approval.Store == controlplane.StoreSQLite && dsn != "" {
			_ = os.MkdirAll(filepath.Dir(dsn), 0o700)
		}
		if cfg.Approval.Store == controlplane.StorePostgres {
			driver, dsn = approval.DriverPostgres, cfg.Approval.DSN.RevealOrEmpty()
		}
		var err error
		var s *approval.SQL
		if dsn == "" {
			err = errors.New("no DSN")
		} else {
			s, err = approval.OpenSQL(sctx, driver, dsn)
		}
		d.result(
			"approval store",
			err,
			cfg.Approval.Store+" reachable and migrated",
			"Check approval.path / approval.dsn and that the database accepts connections.",
		)
		if err == nil {
			if cfg.Listen != "" {
				d.accounts(sctx, s)
			}
			if len(cfg.Rules) > 0 {
				d.reviews(sctx, s)
			}
			_ = s.Close()
		}
	}
	if w := cfg.SharedStoreWarning(); w != "" {
		d.add("replicas", checkWarn, w, "Set approval.store: postgres before running more than one replica.")
	}
	if r := cfg.Redis; r != nil {
		client := redis.NewClient(&redis.Options{Addr: r.Address, Password: r.Password.RevealOrEmpty(), DB: r.DB})
		err := client.Ping(sctx).Err()
		client.Close()
		d.result("redis", err, r.Address+" reachable", "Check redis.address, redis.password and network access.")
	}
}

// reviews reports how many rule-matched tools are approved and waiting.
func (d *checker) reviews(ctx context.Context, s *approval.SQL) {
	store, err := exports.OpenReviews(ctx, s.DB(), s.Dialect())
	if err != nil {
		d.add("tool review", checkFail, err.Error(), "Check that the approval database accepts schema changes.")
		return
	}
	all, err := store.List(ctx, "")
	if err != nil {
		d.add("tool review", checkFail, err.Error(), "")
		return
	}
	count := map[exports.ReviewState]int{}
	for _, r := range all {
		count[r.State]++
	}
	detail := fmt.Sprintf("%d approved, %d pending", count[exports.ReviewApproved], count[exports.ReviewPending])
	switch {
	case count[exports.ReviewApproved] == 0:
		d.add("tool review", checkWarn, detail+": rules expose nothing yet",
			"Run `airlock exports sync`, then approve in the console or with `airlock exports approve`.")
	case count[exports.ReviewPending] > 0:
		d.add("tool review", checkWarn, detail, "Review pending tools in the console or with `airlock exports review`.")
	default:
		d.add("tool review", checkOK, detail, "")
	}
}

// Failed counts failed checks.
func (r Report) Failed() int {
	n := 0
	for _, c := range r.Checks {
		if c.Status == checkFail {
			n++
		}
	}
	return n
}

// Write prints the report as aligned text (with fix hints) or JSON.
func (r Report) Write(w io.Writer, asJSON bool) error {
	if asJSON {
		raw, err := json.Marshal(r)
		if err != nil {
			return err
		}
		_, err = w.Write(append(raw, '\n'))
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	for _, c := range r.Checks {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", strings.ToUpper(c.Status), c.Name, c.Detail)
		if c.Hint != "" && (c.Status == checkFail || c.Status == checkWarn) {
			fmt.Fprintf(tw, "\t\t  fix: %s\n", c.Hint)
		}
	}
	return tw.Flush()
}
