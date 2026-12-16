package runner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

func TestK8sDriverReconcileAndOCI(t *testing.T) {
	// Mock OCI registry v2.
	ociSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/mcp/manifests/v1":
			w.Header().Set("Docker-Content-Digest", "sha256:abcdef0123456789")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"config": map[string]any{"digest": "sha256:cfg123"},
			})
		case "/v2/org/mcp/blobs/sha256:cfg123":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"config": map[string]any{
					"Entrypoint": []string{"/usr/bin/mcp"},
					"Cmd":        []string{"--stdio"},
					"User":       "0:0",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ociSrv.Close()

	var mu sync.Mutex
	objects := map[string]map[string]any{}

	k8sSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			if strings.Contains(r.URL.Path, "/pods") && !strings.Contains(r.URL.Path, "/log") {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"items": []map[string]any{
						{
							"metadata": map[string]any{"name": "airlock-mcp-demo-xyz", "labels": map[string]string{k8sUpstreamLabel: "demo"}},
							"status": map[string]any{
								"containerStatuses": []map[string]any{{"ready": true, "restartCount": 0}},
							},
						},
					},
				})
				return
			}
			if obj, ok := objects[r.URL.Path]; ok {
				_ = json.NewEncoder(w).Encode(obj)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/secrets") ||
				strings.HasSuffix(r.URL.Path, "/deployments") ||
				strings.HasSuffix(r.URL.Path, "/services") ||
				strings.HasSuffix(r.URL.Path, "/networkpolicies") {
				_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
				return
			}
			http.NotFound(w, r)
		case http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			meta, _ := body["metadata"].(map[string]any)
			name, _ := meta["name"].(string)
			objects[r.URL.Path+"/"+name] = body
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(body)
		case http.MethodPut:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			objects[r.URL.Path] = body
			_ = json.NewEncoder(w).Encode(body)
		case http.MethodDelete:
			delete(objects, r.URL.Path)
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer k8sSrv.Close()

	ociHost := strings.TrimPrefix(ociSrv.URL, "http://")
	k := &k8sDriver{
		apiServer:   k8sSrv.URL,
		token:       "k8s-tok",
		namespace:   "airlock",
		bridgeImage: "ghcr.io/kochabx/airlock:0.2.0",
		client:      k8sSrv.Client(),
		ociClient:   ociSrv.Client(),
		ociScheme:   "http",
		imageCache:  make(map[string]controlplane.RunnerImageMeta),
		bridgeToks:  make(map[string]string),
		desiredPort: make(map[string]int),
		desiredPath: make(map[string]string),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := k.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
	err := k.Reconcile(ctx, []controlplane.RunnerWorkload{{
		Name:     "demo",
		Image:    ociHost + "/org/mcp:v1",
		Network:  "isolated",
		SpecHash: "hash-1",
		Env:      map[string]string{"TOKEN": "val"},
	}})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	mu.Lock()
	deploy := objects["/apis/apps/v1/namespaces/airlock/deployments/airlock-mcp-demo"]
	np := objects["/apis/networking.k8s.io/v1/namespaces/airlock/networkpolicies/airlock-mcp-demo"]
	mu.Unlock()
	if deploy == nil || np == nil {
		t.Fatalf("expected deployment and networkpolicy to be created, got keys: %v", len(objects))
	}

	// Verify initContainer bridge injection and non-root UID fallback (0:0 -> 65532).
	spec := deploy["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	sc := spec["securityContext"].(map[string]any)
	if int(sc["runAsUser"].(float64)) != 65532 {
		t.Fatalf("expected non-root fallback 65532, got %v", sc["runAsUser"])
	}
	if len(spec["initContainers"].([]any)) != 1 {
		t.Fatalf("expected initContainer for stdio-bridge")
	}

	// Verify status mapping.
	st := k.Status(ctx)
	if st["demo"].Phase != "ready" {
		t.Fatalf("expected ready status, got %+v", st["demo"])
	}
}

func TestResolveOCIImageFollowsBlobRedirect(t *testing.T) {
	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("registry Authorization leaked to CDN: %q", r.Header.Get("Authorization"))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"config": map[string]any{
				"Entrypoint": []string{"/app/docker-entrypoint.sh", "postgres-mcp"},
				"Cmd":        []string{"--transport=stdio"},
				"User":       "1000",
			},
		})
	}))
	defer cdnSrv.Close()

	regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/crystaldba/postgres-mcp/manifests/latest":
			w.Header().Set("Docker-Content-Digest", "sha256:deadbeef")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"config": map[string]any{"digest": "sha256:cfg999"},
			})
		case "/v2/crystaldba/postgres-mcp/blobs/sha256:cfg999":
			http.Redirect(w, r, cdnSrv.URL+"/signed-blob", http.StatusTemporaryRedirect)
		default:
			http.NotFound(w, r)
		}
	}))
	defer regSrv.Close()

	client := &http.Client{CheckRedirect: netguard.NoRedirect}
	regHost := strings.TrimPrefix(regSrv.URL, "http://")
	meta, err := resolveOCIImage(context.Background(), client, "http", regHost+"/crystaldba/postgres-mcp:latest", dockerAuthConfig{})
	if err != nil {
		t.Fatalf("resolveOCIImage: %v", err)
	}
	if len(meta.Entrypoint) != 2 || meta.Entrypoint[0] != "/app/docker-entrypoint.sh" || meta.Entrypoint[1] != "postgres-mcp" {
		t.Fatalf("Entrypoint = %v, want [/app/docker-entrypoint.sh postgres-mcp]", meta.Entrypoint)
	}
	if meta.User != "1000" {
		t.Fatalf("User = %q, want 1000", meta.User)
	}
}
