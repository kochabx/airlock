package app

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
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

// doctorStateStores holds opened store handles for state checks.
type doctorStateStores struct {
	Accounts iam.AccountStore
	Reviews  brokercp.ReviewStore
	Close    func() error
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
func Check(ctx context.Context, path string) Report {
	d := &checker{}
	//nolint:contextcheck // The local file loader has no request-scoped operations.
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
