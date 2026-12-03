package canonicalizer

import (
	"context"
	"slices"
	"testing"

	"airlock/internal/broker"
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
