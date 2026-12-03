package app

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"airlock/internal/controlplane"
	"airlock/internal/policy"
)

// ShadowCompare evaluates every OPA input document in inputs (JSONL) with
// the active policy and the candidate directory, and reports each decision
// that would change.
func ShadowCompare(ctx context.Context, cfg controlplane.Config, candidate string, inputs io.Reader, out io.Writer) error {
	var tools []string
	for _, t := range cfg.Tools {
		tools = append(tools, t.Name)
	}
	compile := func(dir string) (*policy.Compiled, error) {
		src, err := policy.LoadDirectoryWith(dir, controlplane.Decode)
		if err != nil {
			return nil, err
		}
		return policy.Compile(ctx, tools, cfg.Namespaces, src)
	}
	active, err := compile(cfg.Policy.Directory)
	if err != nil {
		return err
	}
	next, err := compile(candidate)
	if err != nil {
		return err
	}
	scanner := bufio.NewScanner(inputs)
	scanner.Buffer(make([]byte, 1<<20), 16<<20)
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
	fmt.Fprintf(out, "%d inputs, %d decisions changed (%.1f%%)\n", total, differ, 100*float64(differ)/float64(max(total, 1)))
	return scanner.Err()
}

// BundleServer serves the policy directory as a signed bundle at
// /bundles/airlock.tar.gz, rebuilt when the sources change, plus a detached
// ML-DSA-65 signature when mldsaSeed is set.
func BundleServer(dir, rsaKey, mldsaSeed string, logger *slog.Logger) http.Handler {
	var mu sync.Mutex
	var cached []byte
	var signature, etag string
	build := func() ([]byte, string, error) {
		src, err := policy.LoadDirectoryWith(dir, controlplane.Decode)
		if err != nil {
			return nil, "", err
		}
		digest := sha256.New()
		raw, _ := json.Marshal(src, json.Deterministic(true))
		digest.Write(raw)
		tag := fmt.Sprintf(`"%x"`, digest.Sum(nil)[:12])
		mu.Lock()
		defer mu.Unlock()
		if tag == etag {
			return cached, etag, nil
		}
		var buffer bytes.Buffer
		if err := policy.BuildBundle(&buffer, dir, rsaKey, strings.Trim(tag, `"`), controlplane.Decode); err != nil {
			return nil, "", err
		}
		if mldsaSeed != "" {
			if signature, err = policy.SignDetached(buffer.Bytes(), mldsaSeed); err != nil {
				return nil, "", err
			}
		}
		cached, etag = buffer.Bytes(), tag
		return cached, etag, nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /bundles/airlock.tar.gz", func(w http.ResponseWriter, r *http.Request) {
		body, tag, err := build()
		if err != nil {
			logger.Error("bundle build failed", "error", err)
			http.Error(w, "bundle unavailable", http.StatusInternalServerError)
			return
		}
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(body)
	})
	mux.HandleFunc("GET /bundles/airlock.tar.gz.mldsa", func(w http.ResponseWriter, r *http.Request) {
		if mldsaSeed == "" {
			http.NotFound(w, r)
			return
		}
		if _, _, err := build(); err != nil {
			http.Error(w, "bundle unavailable", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		_, _ = w.Write([]byte(signature))
	})
	return mux
}
