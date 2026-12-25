package app

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/ingress/admin"
)

// OpenAudit builds the audit sink: a JSONL file (hash-chained when
// configured), stderr, ClickHouse and syslog. Every sink must accept an
// event for the write to count as successful.
//
// On error everything opened so far is closed and the closer is a no-op.
func OpenAudit(cfg controlplane.Config) (_ audit.Sink, _ func() error, err error) {
	var sinks audit.Sinks
	var closers []io.Closer
	closeAll := func() error {
		var errs []error
		for _, c := range closers {
			errs = append(errs, c.Close())
		}
		return errors.Join(errs...)
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, closeAll())
		}
	}()
	noop := func() error { return nil }
	if cfg.Audit.File != "" {
		if cfg.Audit.HashChain {
			chain, file, err := audit.OpenChain(cfg.Audit.File)
			if err != nil {
				return nil, noop, err
			}
			closers = append(closers, file)
			sinks = append(sinks, chain)
		} else {
			file, err := os.OpenFile(cfg.Audit.File, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
			if err != nil {
				return nil, noop, err
			}
			closers = append(closers, file)
			sinks = append(sinks, &audit.JSONL{Writer: file})
		}
	}
	if cfg.Audit.Stderr {
		sinks = append(sinks, &audit.JSONL{Writer: os.Stderr})
	}
	if c := cfg.Audit.ClickHouse; c != nil {
		password := ""
		if !c.Password.IsZero() {
			var err error
			if password, err = c.Password.Reveal(); err != nil {
				return nil, noop, err
			}
		}
		sink, err := audit.NewClickHouse(c.URL, c.Table, c.User, password)
		if err != nil {
			return nil, noop, err
		}
		sinks = append(sinks, sink)
	}
	if cfg.Audit.Syslog != "" {
		s, err := audit.DialSyslog(cfg.Audit.Syslog)
		if err != nil {
			return nil, noop, err
		}
		closers = append(closers, s)
		sinks = append(sinks, s)
	}
	return audit.MetricsSink{Sink: sinks}, closeAll, nil
}

// openForensics opens the forensic log once per gateway: the pipeline and
// the LLM proxy share the instance, so their appends never interleave in
// forensics.jsonl through two independent file handles.
func openForensics(cfg controlplane.Config, gw *Gateway) (*audit.Forensics, error) {
	gw.forensicsMu.Lock()
	defer gw.forensicsMu.Unlock()
	if gw.forensics != nil || cfg.Audit.ForensicsFile == "" {
		return gw.forensics, nil
	}
	key, err := os.ReadFile(cfg.Audit.ForensicsPublicKeyFile)
	if err != nil {
		return nil, err
	}
	file, err := os.OpenFile(cfg.Audit.ForensicsFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	foren, err := audit.NewForensics(file, string(key))
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	gw.lifecycle.closers = append(gw.lifecycle.closers, file)
	gw.forensics = foren
	return foren, nil
}

// AuditSearcher backs GET /admin/audit, returning a paginated slice of
// matching events (oldest first within the page) from the database audit log,
// or else from the local JSONL audit file. With neither it reports the log as
// unsearchable.
func AuditSearcher(store broker.AuditStore, file string) func(context.Context, admin.AuditQuery) (broker.AuditPage, error) {
	return func(ctx context.Context, q admin.AuditQuery) (broker.AuditPage, error) {
		query := broker.AuditQuery{
			TraceID: q.TraceID, Tool: q.Tool, Subject: q.Subject, Outcome: q.Outcome, PlanID: q.PlanID,
			Since: q.SinceTime, Until: q.UntilTime, Limit: max(q.Limit, 1), Offset: max(q.Offset, 0), HidePre: q.HidePre,
		}
		switch {
		case store != nil:
			return store.SearchPage(ctx, query)
		case file != "":
			//nolint:gosec // G304: operator-configured audit file path
			f, err := os.Open(file)
			if err != nil {
				return broker.AuditPage{}, err
			}
			defer func() { _ = f.Close() }()
			info, err := f.Stat()
			if err != nil {
				return broker.AuditPage{}, err
			}
			return audit.SearchPage(ctx, f, info.Size(), query)
		default:
			return broker.AuditPage{}, admin.ErrAuditUnsearchable
		}
	}
}

// AuditSummarizer backs GET /admin/audit/summary, aggregating events in
// [since, until) from the database audit log, or else from the local JSONL
// audit file. With neither it reports the log as unsearchable.
func AuditSummarizer(store broker.AuditStore, file string) func(context.Context, time.Time, time.Time, int) (broker.AuditSummary, error) {
	return func(ctx context.Context, since, until time.Time, buckets int) (broker.AuditSummary, error) {
		switch {
		case store != nil:
			return store.Summarize(ctx, since, until, buckets)
		case file != "":
			//nolint:gosec // G304: operator-configured audit file path
			f, err := os.Open(file)
			if err != nil {
				return broker.AuditSummary{}, err
			}
			defer func() { _ = f.Close() }()
			info, err := f.Stat()
			if err != nil {
				return broker.AuditSummary{}, err
			}
			return audit.Summarize(ctx, f, info.Size(), since, until, buckets)
		default:
			return broker.AuditSummary{}, admin.ErrAuditUnsearchable
		}
	}
}
