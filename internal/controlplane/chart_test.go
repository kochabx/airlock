package controlplane

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestChartReplicaStorageGuard renders the chart to check that more than one
// replica is refused unless storage.postgres is configured (not merely
// mentioned in a comment).
func TestChartReplicaStorageGuard(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not installed")
	}
	cases := []struct {
		name, values string
		ok           bool
	}{
		{"single replica local", "replicaCount: 1\nconfig:\n  airlock.yaml: |\n    storage:\n      path: /var/lib/airlock/airlock.db\n", true},
		{"multi replica postgres", "replicaCount: 3\n", true},
		{"autoscaling local", "replicaCount: 1\nautoscaling:\n  enabled: true\nconfig:\n  airlock.yaml: |\n    storage:\n      path: /var/lib/airlock/airlock.db\n", false},
		{"postgres only in comment", "replicaCount: 2\nconfig:\n  airlock.yaml: |\n    # postgres: once the database is ready\n    storage:\n      path: /var/lib/airlock/airlock.db\n", false},
		{"invalid config", "replicaCount: 1\nconfig:\n  airlock.yaml: |\n    storage: [\n", false},
		{"standalone ignores replicaCount", "profile: standalone\nreplicaCount: 3\n", true},
		{"standalone autoscaling", "profile: standalone\nautoscaling:\n  enabled: true\n", false},
		{"standalone postgres", "profile: standalone\nconfig:\n  airlock.yaml: |\n    storage:\n      postgres:\n        dsn: \"${AIRLOCK_PLANS_DSN}\"\n", false},
		{"built-in postgres and redis", "postgresql:\n  enabled: true\nredis:\n  enabled: true\n", true},
		{"postgres without password ref", "postgresql:\n  enabled: true\nconfig:\n  airlock.yaml: |\n    storage:\n      postgres:\n        dsn: \"${AIRLOCK_PLANS_DSN}\"\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			values := filepath.Join(t.TempDir(), "values.yaml")
			if err := os.WriteFile(values, []byte(tc.values), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.CommandContext(t.Context(), helm, "template", "t", filepath.Join("..", "..", "charts"), "-f", values).CombinedOutput()
			if tc.ok && err != nil {
				t.Fatalf("render failed: %v\n%s", err, out)
			}
			if !tc.ok && (err == nil || !strings.Contains(string(out), "config.airlock.yaml") && !strings.Contains(string(out), "profile")) {
				t.Fatalf("render accepted, or failed for another reason: %v\n%s", err, out)
			}
		})
	}
}

// TestChartRenders checks what each profile and option puts in the manifests.
func TestChartRenders(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not installed")
	}
	render := func(t *testing.T, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), helm, append([]string{"template", "rel", filepath.Join("..", "..", "charts")}, args...)...).
			CombinedOutput()
		if err != nil {
			t.Fatalf("render: %v\n%s", err, out)
		}
		return string(out)
	}
	for name, c := range map[string]struct {
		args        []string
		has, hasNot []string
	}{
		"ha": {
			has:    []string{"kind: PodDisruptionBudget", "kind: ServiceAccount", "secretName: airlock-trust", "app.kubernetes.io/instance: rel", `- "--ui"`, "path: /readyz", "preStop:"},
			hasNot: []string{"kind: PersistentVolumeClaim", "rel-keys"},
		},
		"single replica": {args: []string{"--set", "replicaCount=1"}, hasNot: []string{"kind: PodDisruptionBudget", "topologySpreadConstraints"}},
		"standalone": {
			args:   []string{"--set", "profile=standalone"},
			has:    []string{"kind: PersistentVolumeClaim", "name: rel-keys", "type: Recreate", "claimName: rel-data", "path: /var/lib/airlock/airlock.db"},
			hasNot: []string{"kind: PodDisruptionBudget", "airlock-trust", "postgres:"},
		},
		"standalone example": {
			args:   []string{"-f", filepath.Join("..", "..", "examples", "standalone", "values.yaml")},
			has:    []string{"kind: PersistentVolumeClaim", "grafana-read", "path: /var/lib/airlock/airlock.db"},
			hasNot: []string{"kind: PodDisruptionBudget", "postgres:"},
		},
		"no ui":         {args: []string{"--set", "ui.enabled=false"}, hasNot: []string{`"--ui"`}},
		"external sa":   {args: []string{"--set", "serviceAccount.create=false", "--set", "serviceAccount.name=ops"}, has: []string{"serviceAccountName: ops"}, hasNot: []string{"kind: ServiceAccount"}},
		"closed policy": {args: []string{"--set", "networkPolicy.ingressNamespaces=null", "--set", "networkPolicy.adminNamespaces=null"}, hasNot: []string{"- from:"}},
		"egress":        {args: []string{"--set", "networkPolicy.egress.enabled=true"}, has: []string{"- Egress", "k8s-app: kube-dns"}},
		"ingress oauth": {args: []string{"--set", "ingress.enabled=true"}, has: []string{"path: /.well-known/oauth-protected-resource", "path: /oauth/"}},
		"custom listeners": {
			args: []string{"--set", "profile=standalone", "--set-string", `config.airlock\.yaml=listen: '0.0.0.0:9080'
adminListen: '[::]:9081'
storage:
  path: /var/lib/airlock/state.db
`},
			has:    []string{"containerPort: 9080", "containerPort: 9081", "targetPort: http", "targetPort: admin", "- port: http", "- port: admin"},
			hasNot: []string{"containerPort: 8080", "containerPort: 8081"},
		},
		"custom storage DNS domain": {
			args: []string{"--namespace", "ops", "--set", "postgresql.enabled=true", "--set", "redis.enabled=true", "--set", "clusterDomain=corp.internal"},
			has:  []string{"@rel-postgresql.ops.svc.corp.internal:5432", "address: rel-redis.ops.svc.corp.internal:6379"},
		},
		"stores": {
			args:   []string{"--set", "postgresql.enabled=true", "--set", "redis.enabled=true", "--set", "controlPlane.enabled=true"},
			has:    []string{`password: ${AIRLOCK_POSTGRES_PASSWORD}`, "--tls-protocols", "--maxmemory", "path: /healthz"},
			hasNot: []string{"--requirepass", ":$(AIRLOCK_POSTGRES_PASSWORD)@"},
		},
		"runner ha": {
			args:   []string{"--set", "runner.enabled=true", "--set", "runner.replicaCount=2"},
			has:    []string{"kind: Role", "rel-runner", "AIRLOCK_RUNNER_ENDPOINT", "AIRLOCK_RUNNER_TOKEN", "--driver=kubernetes", "--leader-election"},
			hasNot: []string{"containerd.sock"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			out := render(t, c.args...)
			for _, want := range c.has {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q", want)
				}
			}
			for _, unwanted := range c.hasNot {
				if strings.Contains(out, unwanted) {
					t.Errorf("unexpected %q", unwanted)
				}
			}
		})
	}
}
