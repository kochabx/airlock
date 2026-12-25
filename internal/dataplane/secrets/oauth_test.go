package secrets

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

// TestOAuthTokenExchange: the gateway's workload token is exchanged for a
// downstream-scoped token, which is cached until shortly before expiry and
// re-minted after; the endpoint's error description never surfaces.
func TestOAuthTokenExchange(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		id, secret, _ := r.BasicAuth()
		f := r.PostForm
		if id != "airlock" || secret != "s3cret" || f.Get("grant_type") != GrantTokenExchange || f.Get("subject_token") != "workload-jwt" ||
			f.Get("subject_token_type") != TokenTypeJWT || f.Get("audience") != "k8s-mcp" || f.Get("scope") != "pods:read events:read" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_request","error_description":"subject_token=workload-jwt"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"narrow-` + string(rune('0'+calls.Load())) + `","token_type":"Bearer","expires_in":600}`))
	}))
	defer server.Close()
	subject := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(subject, []byte("workload-jwt\n"), 0600); err != nil {
		t.Fatal(err)
	}
	o := &OAuth{TokenURL: server.URL, ClientID: "airlock", ClientSecret: "s3cret", SubjectTokenFile: subject, Audience: "k8s-mcp", Scope: []string{"pods:read", "events:read"}}
	b := &Broker{OAuth: map[string]*OAuth{"k8s": o}}
	p := broker.Principal{Subject: "alice"}
	lease, err := b.Lease(t.Context(), p, "oauth:k8s")
	if err != nil || lease.Values["value"] != "narrow-1" || time.Until(lease.Expires) < 9*time.Minute {
		t.Fatalf("lease: %+v %v", lease, err)
	}
	_ = lease.Release(t.Context())
	if lease, err := b.Lease(t.Context(), p, "oauth:k8s"); err != nil || lease.Values["value"] != "narrow-1" || calls.Load() != 1 {
		t.Fatalf("cached lease: %+v %v (%d calls)", lease, err, calls.Load())
	}
	o.expires = time.Now().Add(expirySkew / 2) // about to expire
	o.refreshAt = o.expires.Add(-expirySkew)
	if lease, err := b.Lease(t.Context(), p, "oauth:k8s"); err != nil || lease.Values["value"] != "narrow-2" {
		t.Fatalf("renewed lease: %+v %v", lease, err)
	}
	o.token, o.Audience = "", "other"
	_, err = b.Lease(t.Context(), p, "oauth:k8s")
	if err == nil || !strings.Contains(err.Error(), "invalid_request") || strings.Contains(err.Error(), "workload-jwt") {
		t.Fatalf("error leaked or missing: %v", err)
	}
	if _, err := b.Lease(t.Context(), p, "oauth:missing"); err == nil {
		t.Fatal("unknown oauth credential accepted")
	}
}

// TestOAuthClientCredentials: without a subject token the client-credentials
// grant is used; non-bearer tokens are refused.
func TestOAuthClientCredentials(t *testing.T) {
	tokenType := "bearer"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("grant_type") != GrantClientCredential || r.PostForm.Get("resource") != "https://grafana.example" || r.PostForm.Has("subject_token") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"cc","token_type":"` + tokenType + `"}`))
	}))
	defer server.Close()
	o := &OAuth{TokenURL: server.URL, ClientID: "airlock", Resource: "https://grafana.example"}
	lease := &Lease{Values: map[string]string{}}
	if err := o.read(t.Context(), lease); err != nil || lease.Values["value"] != "cc" || time.Until(lease.Expires) > 5*time.Minute {
		t.Fatalf("lease: %+v %v", lease, err)
	}
	o.token, tokenType = "", "DPoP"
	if err := o.read(t.Context(), &Lease{Values: map[string]string{}}); err == nil {
		t.Fatal("DPoP token accepted as bearer")
	}
}
