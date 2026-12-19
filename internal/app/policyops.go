package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/policy"
)

// ShadowCompare evaluates every OPA input document in inputs (JSONL) with
// the active policy and the candidate directory, and reports each decision
// that would change.
func ShadowCompare(
	ctx context.Context,
	cfg controlplane.Config,
	candidate string,
	inputs io.Reader,
	out io.Writer,
) error {
	var tools []string
	for _, t := range cfg.Tools {
		tools = append(tools, t.Name)
	}
	compile := func(dir string) (*policy.Compiled, error) {
		src, err := policy.LoadDirectoryWith(dir, controlplane.Decode)
		if err != nil {
			return nil, err
		}
		return policy.Compile(ctx, tools, src, manage.PolicyCompileOptions(cfg)...)
	}
	active, err := compile(cfg.Policy.Directory)
	if err != nil {
		return err
	}
	next, err := compile(candidate)
	if err != nil {
		return err
	}
	scanner := audit.NewLineScanner(inputs)
	total, differ := 0, 0
	for scanner.Scan() {
		var doc map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &doc); err != nil {
			return fmt.Errorf("input line %d: %w", total+1, err)
		}
		total++
		a, errA := policy.EvaluateInput(ctx, active, doc)
		b, errB := policy.EvaluateInput(ctx, next, doc)
		if a.Kind != b.Kind || (errA == nil) != (errB == nil) {
			differ++
			fmt.Fprintf(out, "line %d tool=%v: %s -> %s %v\n", total, doc["tool"], a.Kind, b.Kind, b.Reasons)
		}
	}
	fmt.Fprintf(
		out,
		"%d inputs, %d decisions changed (%.1f%%)\n",
		total,
		differ,
		100*float64(differ)/float64(max(total, 1)),
	)
	return scanner.Err()
}

// BundlePublisher serves signed releases and can notify gateways when a
// newly signed release becomes available.
type BundlePublisher struct {
	http.Handler
	dir    string
	build  func() (*publishedBundle, error)
	logger *slog.Logger
}

type publishedBundle struct {
	body            []byte
	signature, etag string
	revision        int64
}

func BundleServer(dir, rsaKey, mldsaSeed string, logger *slog.Logger) *BundlePublisher {
	var mu sync.Mutex
	var cached *publishedBundle
	build := func() (*publishedBundle, error) {
		mu.Lock()
		defer mu.Unlock()
		src, err := policy.LoadDirectoryWith(dir, controlplane.Decode)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(src, json.Deterministic(true))
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(raw)
		tag := fmt.Sprintf(`"%x"`, digest[:12])
		if cached != nil && tag == cached.etag {
			return cached, nil
		}
		release := &publishedBundle{etag: tag, revision: time.Now().UnixNano()}
		if cached != nil {
			release.revision = max(release.revision, cached.revision+1)
		}
		var buffer bytes.Buffer
		if err := policy.BuildBundleFromSource(&buffer, src, rsaKey, fmt.Sprint(release.revision)); err != nil {
			return nil, err
		}
		release.body = buffer.Bytes()
		if mldsaSeed != "" {
			release.signature, err = policy.SignDetached(release.body, mldsaSeed)
			if err != nil {
				return nil, err
			}
		}
		cached = release
		return release, nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := build(); err != nil {
			http.Error(w, "bundle unavailable", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /bundles/airlock.tar.gz", func(w http.ResponseWriter, r *http.Request) {
		release, err := build()
		if err != nil {
			logger.Error("bundle build failed", "error", err)
			http.Error(w, "bundle unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("ETag", release.etag)
		if r.Header.Get("If-None-Match") == release.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(release.body)
	})
	mux.HandleFunc("GET /bundles/airlock.tar.gz.mldsa", func(w http.ResponseWriter, r *http.Request) {
		if mldsaSeed == "" {
			http.NotFound(w, r)
			return
		}
		release, err := build()
		if err != nil {
			http.Error(w, "bundle unavailable", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(release.signature))
	})
	return &BundlePublisher{Handler: mux, dir: dir, build: build, logger: logger}
}

// WatchPublications signs initial and changed policy inputs, then delivers
// the notification. Retries run only while a release awaits delivery.
func (p *BundlePublisher) WatchPublications(ctx context.Context, notify func(context.Context) error) {
	dir, err := filepath.Abs(p.dir)
	if err != nil {
		p.logger.Error("policy directory unavailable", "error", err)
		return
	}
	loader := &policy.Loader{Directory: dir}
	watcher := controlplane.New(&controlplane.Snapshot[struct{}]{})
	watcher.Logger = p.logger
	pending := make(chan struct{}, 1)
	done := make(chan struct{})
	watchCtx, cancel := context.WithCancel(ctx)
	go func() {
		defer close(done)
		watcher.WatchFilesAndRequest(watchCtx, loader.Files, []string{dir}, func() {
			select {
			case pending <- struct{}{}:
			default:
			}
		})
	}()
	defer func() { cancel(); <-done }()

	var delivered int64
	var retry <-chan time.Time
	failures := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-pending:
		case <-retry:
		}
		retry = nil
		release, err := p.build()
		if err != nil {
			p.logger.Warn("bundle publication failed", "error", err)
			continue
		}
		if release.revision == delivered {
			continue
		}
		if err := notify(ctx); err != nil {
			p.logger.Warn("bundle notification failed", "revision", release.revision, "error", err)
			retry = time.After(manage.SyncBackoff[min(failures, len(manage.SyncBackoff)-1)])
			failures++
			continue
		}
		delivered, failures = release.revision, 0
		p.logger.Info("bundle publication notified", "revision", release.revision)
	}
}
