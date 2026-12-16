package app

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/egress"
)

func (d *checker) openAPIDocuments() {
	for _, name := range slices.Sorted(maps.Keys(d.cfg.Upstreams)) {
		u := d.cfg.Upstreams[name]
		if u.OpenAPI == nil || d.deps.UpstreamOpenAPI == nil {
			continue
		}
		check := "openapi " + name
		tools, err := connector.OpenAPITools(d.deps.UpstreamOpenAPI(u))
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

func (d *checker) servers(ctx context.Context) {
	cfg := d.cfg
	if len(cfg.Upstreams) == 0 {
		return
	}
	var rc brokercp.RunnerClient
	hasStdio := false
	for _, u := range cfg.Upstreams {
		if u.Transport == broker.TransportStdio {
			hasStdio = true
			break
		}
	}
	if hasStdio && d.deps.NewRunnerClient != nil {
		var rerr error
		rc, rerr = d.deps.NewRunnerClient(cfg)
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
	var pins []doctorPin
	var err error
	if d.deps.Fingerprints != nil {
		pins, err = d.deps.Fingerprints(ctx, cfg)
	}
	byUpstream := map[string][]doctorPin{}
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
			d.result(
				"upstream "+name,
				d.connectOnly(ctx, cfg, name, cfg.Upstreams[name], rc),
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

// ConnectOnly starts an MCP session and lists the server's tools.
func connectOnlyDoctor(
	ctx context.Context,
	cfg controlplane.Config,
	name string,
	settings controlplane.Upstream,
	rc brokercp.RunnerClient,
	newConn func(controlplane.Config, string, controlplane.Upstream, brokercp.RunnerClient) *connector.MCP,
) error {
	if newConn == nil {
		return nil
	}
	source := newConn(cfg, name, settings, rc)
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

func (d *checker) connectOnly(ctx context.Context, cfg controlplane.Config, name string, settings controlplane.Upstream, rc brokercp.RunnerClient) error {
	return connectOnlyDoctor(ctx, cfg, name, settings, rc, d.deps.NewConnector)
}
