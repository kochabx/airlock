package app

import (
	"context"
	"encoding/json/v2"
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

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/egress"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/policy"
	"github.com/kochabx/airlock/internal/secrets"
	"github.com/kochabx/airlock/internal/storage/accounts"
	"github.com/kochabx/airlock/internal/storage/planstore"
	"github.com/kochabx/airlock/internal/storage/reviews"
	"github.com/kochabx/airlock/internal/storage/sqldb"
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
	d := &checker{}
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
	d.openAPIDocuments()
	d.servers(ctx)
	d.state(ctx)
	return d.report()
}

// openAPIDocuments loads each transport openapi document and maps the
// listed operations, which is everything but reaching the API.
func (d *checker) openAPIDocuments() {
	for _, name := range slices.Sorted(maps.Keys(d.cfg.Upstreams)) {
		u := d.cfg.Upstreams[name]
		if u.OpenAPI == nil {
			continue
		}
		check := "openapi " + name
		tools, err := connector.OpenAPITools(upstreamSettings(u).OpenAPI)
		if err != nil {
			d.add(check, checkFail, err.Error(), "Fix the document or the operations list in upstreams.yaml.")
			continue
		}
		if u.OpenAPI.SHA256 == "" {
			d.add(check, checkWarn, fmt.Sprintf("%d operations from an unpinned document", len(tools)),
				"Set openapi.sha256 (sha256sum of the document) so an edited file is refused.")
			continue
		}
		d.add(check, checkOK, fmt.Sprintf("%d operations", len(tools)), "")
	}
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
		cfg.SecretKey.Env(): "secretKey",
	}
	if pg := cfg.Storage.Postgres; pg != nil {
		vars[pg.DSN.Env()] = "storage.postgres.dsn"
	}
	if cfg.Metrics != nil {
		vars[cfg.Metrics.Token.Env()] = "metrics.token"
	}
	if r := cfg.Storage.Redis; r != nil {
		vars[r.Password.Env()] = "storage.redis.password"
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
	if l := cfg.Approval.Lark; l != nil {
		vars[l.AppID.Env()], vars[l.AppSecret.Env()] = "approval.lark.appId", "approval.lark.appSecret"
	}
	for alias, name := range cfg.Secrets.Env {
		vars[name] = "secrets.env." + alias
	}
	// The same enumeration ApplyPlugins reserves: any credential the
	// configuration reads that the labels above do not name.
	for _, name := range cfg.SecretEnvNames() {
		if _, ok := vars[name]; !ok {
			vars[name] = "configuration secret"
		}
	}
	delete(vars, "")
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
		read["tls.caFile"], read["tls.certFile"], read["tls.keyFile"] = cfg.TLS.CAFile, cfg.TLS.CertFile, cfg.TLS.KeyFile
	}
	if v := cfg.Secrets.Vault; v != nil && v.TLS != nil {
		read["secrets.vault.tls.caFile"] = v.TLS.CAFile
		read["secrets.vault.tls.certFile"] = v.TLS.CertFile
		read["secrets.vault.tls.keyFile"] = v.TLS.KeyFile
	}
	for name, b := range cfg.Upstreams {
		if b.TLS != nil {
			prefix := "upstreams." + name + ".tls"
			read[prefix+".caFile"], read[prefix+".certFile"], read[prefix+".keyFile"] = b.TLS.CAFile, b.TLS.CertFile, b.TLS.KeyFile
		}
	}
	if r := cfg.Storage.Redis; r != nil && r.TLS != nil {
		read["storage.redis.tls.caFile"], read["storage.redis.tls.certFile"], read["storage.redis.tls.keyFile"] = r.TLS.CAFile, r.TLS.CertFile, r.TLS.KeyFile
	}
	if rt := cfg.Runtime; rt != nil && rt.TLS != nil {
		read["runtime.tls.caFile"], read["runtime.tls.certFile"], read["runtime.tls.keyFile"] = rt.TLS.CAFile, rt.TLS.CertFile, rt.TLS.KeyFile
	}
	for name, oa := range cfg.Secrets.OAuth {
		if oa.TLS != nil {
			prefix := "secrets.oauth." + name + ".tls"
			read[prefix+".caFile"], read[prefix+".certFile"], read[prefix+".keyFile"] = oa.TLS.CAFile, oa.TLS.CertFile, oa.TLS.KeyFile
		}
	}
	if cfg.A2A != nil {
		for name, ag := range cfg.A2A.Agents {
			if ag.TLS != nil {
				prefix := "a2a.agents." + name + ".tls"
				read[prefix+".caFile"], read[prefix+".certFile"], read[prefix+".keyFile"] = ag.TLS.CAFile, ag.TLS.CertFile, ag.TLS.KeyFile
			}
		}
	}
	if cfg.LLM != nil {
		for name, pc := range cfg.LLM.Providers {
			if pc.TLS != nil {
				prefix := "llm.providers." + name + ".tls"
				read[prefix+".caFile"], read[prefix+".certFile"], read[prefix+".keyFile"] = pc.TLS.CAFile, pc.TLS.CertFile, pc.TLS.KeyFile
			}
		}
	}
	for _, key := range slices.Sorted(maps.Keys(read)) {
		p := resolve(read[key])
		if p == "" {
			continue
		}
		//nolint:gosec // G304: operator-configured file path checked for readability
		f, err := os.Open(p)
		if err == nil {
			_ = f.Close()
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
	if cfg.Storage.IsSQLite() {
		write["storage.path"] = resolve(cfg.Storage.Path)
	}
	for _, key := range slices.Sorted(maps.Keys(write)) {
		if p := write[key]; p != "" {
			dir := filepath.Dir(p)
			if key == "storage.path" {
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
		if s.Transport == broker.TransportStdio {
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
			"Use https (tls in airlock.yaml, or tls.{caFile,certFile,keyFile} on the upstream, for mTLS), or put the server behind the mTLS Gateway in deploy/airlock-k8s/mcp-servers.",
		)
	}
	d.managementPlane()
	if r := d.cfg.Storage.Redis; r != nil && r.TLS == nil {
		if host, _, _ := net.SplitHostPort(r.Address); !controlplane.Loopback(host) {
			d.add(
				"transport redis",
				checkWarn,
				"plaintext connection to "+r.Address,
				"Set storage.redis.tls (and tls.{caFile,certFile,keyFile} for mTLS).",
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
	production := broker.IsProduction(cfg.Environment) || !controlplane.Loopback(host)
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
	_ = f.Close()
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
		if r.RouteByArg != nil {
			for _, target := range r.RouteByArg.Targets {
				if target.SecretRef != "" {
					refs[target.SecretRef] = true
				}
			}
		}
	}
	for _, t := range cfg.Tools {
		if t.SecretRef != "" {
			refs[t.SecretRef] = true
		}
	}
	for name := range cfg.Secrets.OAuth {
		refs["oauth:"+name] = true
	}
	d.gatewaySecrets()
	if len(refs) == 0 && cfg.Secrets.Vault == nil {
		d.add("credentials", checkSkip, "no secret references", "")
		return
	}
	b := &secrets.Broker{Env: cfg.Secrets.Env, Exec: cfg.Secrets.Exec, Reserved: cfg.SecretEnvNames()}
	oauth, err := oauthCredentials(
		cfg.Secrets.OAuth,
		func(s controlplane.SecretString) (string, error) { return s.RevealOrEmpty(), nil },
	)
	if err != nil {
		d.add("credentials oauth", checkFail, err.Error(), "Check secrets.oauth.*.tls.caFile paths.")
	}
	b.OAuth = oauth
	if v := cfg.Secrets.Vault; v != nil {
		var caFile string
		if v.TLS != nil {
			caFile = v.TLS.CAFile
		}
		vault, err := secrets.NewVault(v.Address, v.Token.RevealOrEmpty(), caFile)
		if err != nil {
			d.add("credentials vault", checkFail, err.Error(), "Check secrets.vault.tls.caFile.")
			return
		}
		b.Vault = vault
	}
	who := broker.Principal{
		Subject: cfg.Stdio.Principal, Agent: cfg.Stdio.Agent, Environment: cfg.Environment, AllowedEnvs: []string{cfg.Environment},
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

// expandForCheck expands rules from the approved reviews in the storage
// database, as the gateway does at startup.
func expandForCheck(ctx context.Context, cfg *controlplane.Config) error {
	sctx, cancel := context.WithTimeout(ctx, checkStoreTimeout)
	defer cancel()
	db, err := OpenDB(sctx, cfg.Storage)
	if err != nil {
		return err
	}
	defer db.Close()
	store, err := reviews.Open(sctx, db)
	if err != nil {
		return err
	}
	set, err := approvedSet(sctx, store)
	if err != nil {
		return err
	}
	_, err = controlplane.ExpandFromStore(cfg, set)
	return err
}

// gatewaySecrets checks the gateway's own credentials and key files are
// present: console SSO client secret, OAuth client secrets, plugin key.
func (d *checker) gatewaySecrets() {
	cfg := d.cfg
	if o := cfg.OIDC; o != nil && o.UI != nil && !o.UI.ClientSecret.IsZero() {
		_, err := o.UI.ClientSecret.Reveal()
		d.result("oidc.ui.clientSecret", err, "set", "Export the variable oidc.ui.clientSecret refers to.")
	}
	for _, name := range slices.Sorted(maps.Keys(cfg.Secrets.OAuth)) {
		if secret := cfg.Secrets.OAuth[name].ClientSecret; !secret.IsZero() {
			_, err := secret.Reveal()
			d.result("secrets.oauth."+name+".clientSecret", err, "set", "Export the variable the clientSecret refers to.")
		}
	}
	if file := cfg.Plugins.PublicKeyFile; file != "" {
		_, err := os.Stat(file)
		d.result("plugins.publicKeyFile", err, file, "Point plugins.publicKeyFile at the trusted signing key.")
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
	// Rules expand from the reviewed descriptors first, so the allow-list
	// compiled here is the one the gateway would really run with.
	if len(applied.Rules) > 0 && applied.Storage.Durable() {
		if err := expandForCheck(ctx, &applied); err != nil {
			d.add("rules", checkWarn, err.Error(), "Policy is checked without rule-exposed tools.")
		}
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
		d.result("policy", err, "built-in guardrails", "")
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
	prefix := "upstream " + name + ": "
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
	var rc broker.RunnerClient
	hasStdio := false
	for _, u := range cfg.Upstreams {
		if u.Transport == broker.TransportStdio {
			hasStdio = true
			break
		}
	}
	if hasStdio {
		var rerr error
		rc, rerr = defaultRunnerClient(cfg)
		if rerr != nil {
			d.add("runner", checkFail, rerr.Error(), "Check runtime.endpoint / AIRLOCK_RUNNER_ENDPOINT and TLS settings.")
		} else if rc == nil {
			d.add("runner", checkFail, "container upstreams configured without runner endpoint", "Set AIRLOCK_RUNNER_ENDPOINT or runtime.endpoint.")
		} else {
			defer func() { _ = rc.Close() }()
			if err := rc.Check(ctx); err != nil {
				d.add("runner", checkFail, err.Error(), "Check that airlock runner is running and reachable.")
			} else {
				d.add("runner", checkOK, "reachable", "")
			}
		}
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
				connectOnly(ctx, cfg, name, cfg.Upstreams[name], rc),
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
func connectOnly(ctx context.Context, cfg controlplane.Config, name string, settings controlplane.Upstream, rc broker.RunnerClient) error {
	source := newRunnerAwareMCP(cfg, name, settings, rc)
	start, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	err := source.Start(start)
	if err == nil {
		_, err = source.ListTools(start)
	}
	_ = source.Stop()
	if err != nil && settings.Transport == broker.TransportStdio && rc != nil {
		if logs, lerr := rc.Logs(ctx, name, 0); lerr == nil && len(logs.Lines) > 0 {
			lines := logs.Lines[max(0, len(logs.Lines)-3):]
			texts := make([]string, len(lines))
			for i, l := range lines {
				texts[i] = egress.Processor{}.ScrubLine(l.Line)
			}
			err = fmt.Errorf("%w; stderr: %s", err, strings.Join(texts, " | "))
		}
	}
	return err
}

// accounts reports whether the first administrator exists and whether
// TOTP keys are encrypted at rest.
func (d *checker) accounts(ctx context.Context, db *sqldb.DB) {
	store, err := accounts.Open(ctx, db, nil)
	if err != nil {
		d.add("accounts", checkFail, err.Error(), "Check that the database user may create tables.")
		return
	}
	need, err := store.NeedsSetup(ctx)
	switch {
	case err != nil:
		d.add("accounts", checkFail, err.Error(), "Check the storage database.")
	case need:
		d.add(
			"accounts",
			checkWarn,
			"no administrator yet",
			"Run `airlock account setup-token` for a one-time setup token (the gateway also logs one at start), then open /ui/ on the admin port to create one.",
		)
	default:
		users, _ := store.List(ctx)
		d.add("accounts", checkOK, fmt.Sprintf("%d users", len(users)), "")
	}
	if d.cfg.SecretKey.IsZero() {
		d.add(
			"accounts totp",
			checkWarn,
			"secretKey is not set: users cannot enroll TOTP, so nobody can approve plans or sign in to the console",
			"Set secretKey (32 random bytes, hex or base64) to enable TOTP enrollment and seal plan documents at rest.",
		)
	}
}

// state checks the storage database and Redis.
func (d *checker) state(ctx context.Context) {
	cfg := d.cfg
	sctx, cancel := context.WithTimeout(ctx, checkStoreTimeout)
	defer cancel()
	st := cfg.Storage
	if !st.Durable() {
		detail := "in-memory development mode: plans are lost on restart and there are no user accounts"
		if len(cfg.Rules) > 0 {
			detail += "; rule tools are exposed without review"
		}
		d.add("storage", checkWarn, detail, "Use storage.path (SQLite, one replica) or storage.postgres (several) outside development.")
		return
	}
	db, err := OpenDB(sctx, st)
	if err == nil {
		if _, err = planstore.OpenSQL(sctx, db); err != nil {
			_ = db.Close()
		}
	}
	var what string
	if st.IsPostgres() {
		what = controlplane.StorageModePostgres
	} else {
		what = controlplane.StorageModeSQLite + " " + st.Path
	}
	d.result(
		"storage",
		err,
		what+" reachable and migrated",
		"Check storage.path / storage.postgres.dsn and that the database accepts connections.",
	)
	if err == nil {
		if cfg.Listen != "" {
			d.accounts(sctx, db)
		}
		if len(cfg.Rules) > 0 {
			d.reviews(sctx, db)
		}
		_ = db.Close()
	}
	if r := st.Redis; r != nil {
		client, err := ConnectRedis(sctx, r, checkStoreTimeout)
		if err == nil {
			_ = client.Close()
		}
		d.result("redis", err, r.Address+" reachable", "Check storage.redis address, password, TLS and network access.")
	}
}

// reviews reports how many rule-matched tools are approved and waiting.
func (d *checker) reviews(ctx context.Context, db *sqldb.DB) {
	store, err := reviews.Open(ctx, db)
	if err != nil {
		d.add("tool review", checkFail, err.Error(), "Check that the storage database accepts schema changes.")
		return
	}
	all, err := store.List(ctx, "")
	if err != nil {
		d.add("tool review", checkFail, err.Error(), "")
		return
	}
	// Only tools a rule would expose count: reviews of tools no rule
	// matches (any more) do not change what agents see.
	count := map[broker.ReviewState]int{}
	for _, r := range all {
		if controlplane.MatchingRule(d.cfg.Rules, r.Upstream, r.Tool) > 0 {
			count[r.State]++
		}
	}
	detail := fmt.Sprintf("%d approved, %d pending", count[broker.ReviewApproved], count[broker.ReviewPending])
	switch {
	case count[broker.ReviewApproved] == 0:
		d.add("tool review", checkWarn, detail+": rules expose nothing yet",
			"Run `airlock exports sync`, then approve in the console or with `airlock exports approve`.")
	case count[broker.ReviewPending] > 0:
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
