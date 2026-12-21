package canonicalizer

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func TestManifestEscapeSignals(t *testing.T) {
	multi := `apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: orders}
spec:
  template:
    spec:
      hostPID: "true"
      containers:
        - name: web
          image: web:v2
          securityContext:
            privileged: true
            capabilities: {add: [cap_sys_admin, NET_BIND_SERVICE]}
          env:
            - name: DB
              valueFrom: {secretKeyRef: {name: db, key: password}}
      volumes:
        - name: root
          hostPath: {path: /etc/../}
---
apiVersion: v1
kind: Secret
metadata: {name: db, namespace: payments}
`
	f, err := Manifest(multi)
	if err != nil {
		t.Fatal(err)
	}
	if f.Kind != "Deployment" || !slices.Equal(f.Kinds, []string{"Deployment", "Secret"}) || !slices.Equal(f.Namespaces, []string{"orders", "payments"}) {
		t.Fatalf("objects wrong: %+v", f)
	}
	if !f.Privileged || !f.HostPID || f.HostNetwork || !f.ReadsSecret || !slices.Equal(f.HostPaths, []string{"/"}) || !slices.Equal(f.AddedCapabilities, []string{"NET_BIND_SERVICE", "SYS_ADMIN"}) {
		t.Fatalf("signals wrong: %+v", f)
	}

	patch := []any{
		map[string]any{"op": "add", "path": "/spec/template/spec/hostNetwork", "value": true},
		map[string]any{"op": "replace", "path": "/spec/template/spec/volumes/0/hostPath", "value": map[string]any{"path": "/var/run/docker.sock"}},
	}
	f, err = Manifest(patch)
	if err != nil || !f.HostNetwork || !slices.Equal(f.HostPaths, []string{"/var/run/docker.sock"}) {
		t.Fatalf("JSON Patch signals missed: %+v %v", f, err)
	}
	f, err = Manifest(`{"spec":{"template":{"spec":{"containers":[{"name":"web","securityContext":{"allowPrivilegeEscalation":true}}]}}}}`)
	if err != nil || !f.AllowPrivilegeEscalation {
		t.Fatalf("merge patch signals missed: %+v %v", f, err)
	}

	harmless, err := Manifest(map[string]any{"spec": map[string]any{"replicas": 3, "template": map[string]any{"metadata": map[string]any{"annotations": map[string]any{"rollout": "1"}}}}})
	if err != nil || harmless.Privileged || len(harmless.HostPaths) != 0 || !slices.Equal(harmless.ModifiedPaths, []string{"spec.replicas", "spec.template.metadata.annotations.rollout"}) {
		t.Fatalf("harmless patch facts wrong: %+v %v", harmless, err)
	}
	for _, bad := range []any{"", 42, "{not json", "a: [unterminated"} {
		if _, err := Manifest(bad); err == nil {
			t.Errorf("accepted %v", bad)
		}
	}
}

func TestCanonicalizeManifest(t *testing.T) {
	binding := broker.BindingMeta{Canonical: broker.CanonicalSpec{Kind: "k8s_manifest", Arg: "resource"}}
	facts, err := Canonicalizer{}.Canonicalize(context.Background(), &broker.Call{Args: map[string]any{"resource": "kind: Pod\nspec: {hostNetwork: true}\n"}}, binding)
	if err != nil || facts["k8s_manifest"].(map[string]any)["hostNetwork"] != true {
		t.Fatalf("manifest facts missing: %v %v", facts, err)
	}
	if _, err := (Canonicalizer{}).Canonicalize(context.Background(), &broker.Call{Args: map[string]any{}}, binding); err == nil {
		t.Fatal("missing manifest argument accepted")
	}
}

func TestManifestBypasses(t *testing.T) {
	list := `{"apiVersion":"v1","kind":"List","items":[{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"kube-system"},"spec":{"hostPID":true}}]}`
	facts, err := Manifest(list)
	if err != nil || !facts.HostPID || !slices.Contains(facts.Kinds, "Pod") || !slices.Contains(facts.Namespaces, "kube-system") {
		t.Fatalf("List items not expanded: %+v %v", facts, err)
	}
	if _, err := Manifest("kind: List\nitems: []\n"); err == nil {
		t.Fatal("empty Kubernetes List accepted")
	}
	if _, err := Manifest("[" + strings.Repeat("{},", maxManifestDocs) + "{}]"); err == nil {
		t.Fatal("oversized JSON document array accepted")
	}
	moved, err := Manifest(`[{"op":"move","from":"/spec/volumes/0/hostPath","path":"/spec/volumes/1/hostPath"}]`)
	if err != nil || len(moved.HostPaths) == 0 || !slices.Contains(moved.ModifiedPaths, "spec.volumes.0.hostPath") {
		t.Fatalf("move facts: %+v, %v", moved, err)
	}
	multi := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  namespace: app\n---\napiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n"
	if facts, _ := Manifest(multi); !facts.NamespaceMissing {
		t.Fatal("second document without namespace not flagged")
	}
	patch := []any{
		map[string]any{"op": "add", "path": "/spec/containers/0/securityContext/capabilities/add/0", "value": "SYS_ADMIN"},
		map[string]any{"op": "remove", "path": "/spec/securityContext"},
		map[string]any{"op": "copy", "from": "/spec/x", "path": "/spec/hostNetwork"},
	}
	facts, err = Manifest(patch)
	if err != nil || !slices.Contains(facts.AddedCapabilities, "SYS_ADMIN") || !facts.HostNetwork ||
		!slices.Contains(facts.ModifiedPaths, "spec.securityContext") {
		t.Fatalf("JSON patch signals missed: %+v %v", facts, err)
	}
	big := map[string]any{}
	for i := range maxPaths + 5 {
		big[strconv.Itoa(i)] = i
	}
	if _, err := Manifest(map[string]any{"data": big}); err == nil {
		t.Fatal("manifest beyond maxPaths accepted")
	}
	bomb := "a: &a [x,x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]\n"
	if _, err := Manifest(bomb); err == nil {
		t.Fatal("alias bomb accepted")
	}
}
