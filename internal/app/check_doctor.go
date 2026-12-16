package app

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/exports"
	"github.com/kochabx/airlock/internal/secrets"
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

// Pin describes one tool's configured vs live descriptor fingerprint.
type doctorPin struct {
	Upstream   string
	Tool       string
	Downstream string
	Configured string
	SHA256     string
}

// doctorStateStores holds opened store handles for state checks.
type doctorStateStores struct {
	Accounts iam.AccountStore
	Reviews  brokercp.ReviewStore
	Close    func() error
}

// doctorDeps injects external runtime, storage, and connector factories into Check.
type doctorDeps struct {
	ApplyPlugins     func(controlplane.Config) (controlplane.Config, error)
	CompileCatalog   func(controlplane.Config) (*exports.Catalog, error)
	ExpandFromStore  func(ctx context.Context, cfg *controlplane.Config) error
	OpenState        func(ctx context.Context, st controlplane.Storage) (doctorStateStores, error)
	PingRedis        func(ctx context.Context, r *controlplane.Redis) error
	NewRunnerClient  func(controlplane.Config) (brokercp.RunnerClient, error)
	NewConnector     func(cfg controlplane.Config, name string, settings controlplane.Upstream, rc brokercp.RunnerClient) *connector.MCP
	Fingerprints     func(ctx context.Context, cfg controlplane.Config) ([]doctorPin, error)
	OAuthCredentials func(map[string]controlplane.OAuthCredential) (map[string]*secrets.OAuth, error)
	UpstreamOpenAPI  func(controlplane.Upstream) *connector.OpenAPI
}

type checker struct {
	cfg    controlplane.Config
	deps   doctorDeps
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

func (d *checker) report() Report {
	r := Report{OK: true, Checks: d.checks}
	for _, c := range d.checks {
		if c.Status == checkFail {
			r.OK = false
		}
	}
	return r
}

// Check runs every pre-flight check against the configuration at path.
// It never stops at the first failure, so one run lists every problem.
func runDoctorCheck(ctx context.Context, path string, deps doctorDeps) Report {
	d := &checker{deps: deps}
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

var _ = broker.TransportStdio // keep broker import used if needed
