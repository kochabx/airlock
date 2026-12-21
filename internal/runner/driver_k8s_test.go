package runner

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

func TestK8sDriverReconcileAndOCI(t *testing.T) {
	// Mock OCI registry v2 with content-addressed manifest and configuration.
	config := []byte(`{"config":{"Entrypoint":["/usr/bin/mcp"],"Cmd":["--stdio"],"User":"0:0"}}`)
	configDigest := ociDigest(config)
	manifest := []byte(`{"config":{"digest":"` + configDigest + `"}}`)
	manifestDigest := ociDigest(manifest)
	ociSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/org/mcp/manifests/" + manifestDigest:
			w.Header().Set("Docker-Content-Digest", manifestDigest)
			_, _ = w.Write(manifest)
		case "/v2/org/mcp/blobs/" + configDigest:
			_, _ = w.Write(config)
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
		Name:         "demo",
		Image:        ociHost + "/org/mcp:v1",
		PinnedDigest: manifestDigest,
		Network:      "isolated",
		SpecHash:     "hash-1",
		Env:          map[string]string{"TOKEN": "val"},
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
	config := []byte(`{"config":{"Entrypoint":["/app/docker-entrypoint.sh","postgres-mcp"],"Cmd":["--transport=stdio"],"User":"1000"}}`)
	configDigest := ociDigest(config)
	manifest := []byte(`{"config":{"digest":"` + configDigest + `"}}`)
	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("registry Authorization leaked to CDN: %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write(config)
	}))
	defer cdnSrv.Close()

	regSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/crystaldba/postgres-mcp/manifests/latest":
			w.Header().Set("Docker-Content-Digest", ociDigest(manifest))
			_, _ = w.Write(manifest)
		case "/v2/crystaldba/postgres-mcp/blobs/" + configDigest:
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

func TestBuildNetworkPolicyIsolatedEgressAllow(t *testing.T) {
	k := &k8sDriver{namespace: "airlock", runnerNamespace: "airlock"}
	w := controlplane.RunnerWorkload{
		Name:        "mongo",
		Image:       "mongodb/mongodb-mcp-server:latest",
		Network:     "isolated",
		EgressAllow: []string{"10.10.1.20:27017", "10.10.2.0/24"},
	}
	np := k.buildNetworkPolicyManifest(w, "airlock-mcp-mongo", 8080, map[string]string{"app": "airlock"})
	spec := np["spec"].(map[string]any)
	egress := spec["egress"].([]map[string]any)
	if len(egress) != 4 {
		t.Fatalf("expected 4 egress rules (DNS, public, 2 allowlist), got %d", len(egress))
	}

	dns := egress[0]["to"].([]map[string]any)[0]
	for selector, labels := range map[string]map[string]string{
		"namespaceSelector": {"kubernetes.io/metadata.name": "kube-system"},
		"podSelector":       {"k8s-app": "kube-dns"},
	} {
		got := dns[selector].(map[string]any)["matchLabels"].(map[string]string)
		for key, value := range labels {
			if got[key] != value {
				t.Fatalf("DNS %s: %v", selector, got)
			}
		}
	}
	ipv6 := egress[1]["to"].([]map[string]any)[1]["ipBlock"].(map[string]any)
	if ipv6["cidr"] != "::/0" || !reflect.DeepEqual(ipv6["except"], []string{"fc00::/7", "fe80::/10", "::1/128", "fd00:ec2::254/128", "64:ff9b::/96"}) {
		t.Fatalf("IPv6 public rule: %v", ipv6)
	}

	// Verify 100.64.0.0/10 is included in the default except list.
	publicRule := egress[1]["to"].([]map[string]any)[0]["ipBlock"].(map[string]any)
	except := publicRule["except"].([]string)
	hasCGNAT := false
	for _, c := range except {
		if c == "100.64.0.0/10" {
			hasCGNAT = true
		}
	}
	if !hasCGNAT {
		t.Fatalf("expected 100.64.0.0/10 in except list, got %v", except)
	}

	// Verify 10.10.1.20:27017 rule.
	r1 := egress[2]
	r1CIDR := r1["to"].([]map[string]any)[0]["ipBlock"].(map[string]any)["cidr"].(string)
	if r1CIDR != "10.10.1.20/32" {
		t.Fatalf("rule 1 cidr = %q, want 10.10.1.20/32", r1CIDR)
	}
	r1Ports := r1["ports"].([]map[string]any)
	if len(r1Ports) != 1 || r1Ports[0]["protocol"] != "TCP" || r1Ports[0]["port"] != 27017 {
		t.Fatalf("rule 1 ports = %v, want TCP 27017", r1Ports)
	}

	// Verify 10.10.2.0/24 rule (no port restriction).
	r2 := egress[3]
	r2CIDR := r2["to"].([]map[string]any)[0]["ipBlock"].(map[string]any)["cidr"].(string)
	if r2CIDR != "10.10.2.0/24" {
		t.Fatalf("rule 2 cidr = %q, want 10.10.2.0/24", r2CIDR)
	}
	if _, hasPorts := r2["ports"]; hasPorts {
		t.Fatalf("rule 2 should not set ports, got %v", r2["ports"])
	}
}
