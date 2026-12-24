package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/netguard"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes/fake"
)

func newTestK8sDriver(cs *fake.Clientset, ociSrv *httptest.Server) *k8sDriver {
	bgCtx, bgCancel := context.WithCancel(context.Background())
	k := &k8sDriver{
		clientset:       cs,
		namespace:       "airlock",
		runnerNamespace: "airlock",
		bridgeImage:     "ghcr.io/kochabx/airlock:0.2.0",
		ociScheme:       "http",
		imageCache:      make(map[string]controlplane.RunnerImageMeta),
		bridgeToks:      make(map[string]string),
		desiredPort:     make(map[string]int),
		desiredPath:     make(map[string]string),
		proxies:         make(map[string]http.Handler),
		logStreams:      make(map[string]*podLogStream),
		bgCtx:           bgCtx,
		bgCancel:        bgCancel,
		leaderObserved:  make(chan struct{}),
	}
	if ociSrv != nil {
		k.ociClient = ociSrv.Client()
	}
	return k
}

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

	cs := fake.NewClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "airlock-mcp-demo-xyz",
			Namespace: "airlock",
			Labels: map[string]string{
				k8sManagedByLabel: k8sManagedByValue,
				k8sPartOfLabel:    k8sPartOfValue,
				k8sUpstreamLabel:  "demo",
			},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{Ready: true, RestartCount: 0}},
		},
	})
	k := newTestK8sDriver(cs, ociSrv)
	defer func() { _ = k.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := k.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
	ociHost := strings.TrimPrefix(ociSrv.URL, "http://")
	err := k.Reconcile(ctx, []controlplane.RunnerWorkload{{
		Name:         "demo",
		Image:        ociHost + "/org/mcp:v1",
		PinnedDigest: manifestDigest,
		Network:      "isolated",
		SpecHash:     "hash-1",
		Env:          map[string]string{"TOKEN": "val"},
		Mounts: []controlplane.RunnerMount{
			{Kind: "secret", Name: "prod-kube", MountPath: "/etc/mcp/kubeconfig", Key: "config"},
			{Kind: "secret", Name: "prod-kube", MountPath: "/etc/mcp/ca.crt", Key: "ca.crt"},
			{Kind: "configMap", Name: "mcp-cfg", MountPath: "/etc/mcp/conf"},
		},
	}})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}

	deploy, err := cs.AppsV1().Deployments("airlock").Get(ctx, "airlock-mcp-demo", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get deployment: %v", err)
	}
	if _, err := cs.NetworkingV1().NetworkPolicies("airlock").Get(ctx, "airlock-mcp-demo", metav1.GetOptions{}); err != nil {
		t.Fatalf("Get networkpolicy: %v", err)
	}

	// Verify initContainer bridge injection and non-root UID fallback (0:0 -> 65532).
	spec := deploy.Spec.Template.Spec
	if spec.SecurityContext == nil || spec.SecurityContext.RunAsUser == nil || *spec.SecurityContext.RunAsUser != 65532 {
		t.Fatalf("expected non-root fallback 65532, got %+v", spec.SecurityContext)
	}
	if len(spec.InitContainers) != 1 {
		t.Fatalf("expected 1 initContainer for stdio-bridge, got %d", len(spec.InitContainers))
	}

	// Verify Secret/ConfigMap volumes are deduplicated and mounted read-only.
	var extVolCount int
	for _, v := range spec.Volumes {
		if strings.HasPrefix(v.Name, "ext-vol-") {
			extVolCount++
		}
	}
	if extVolCount != 2 {
		t.Fatalf("expected 2 deduplicated external volumes, got %d", extVolCount)
	}
	var extMountPaths []string
	for _, vm := range spec.Containers[0].VolumeMounts {
		if strings.HasPrefix(vm.Name, "ext-vol-") {
			if !vm.ReadOnly {
				t.Fatalf("expected readOnly mount: %+v", vm)
			}
			extMountPaths = append(extMountPaths, vm.MountPath)
		}
	}
	if len(extMountPaths) != 3 {
		t.Fatalf("expected 3 external volumeMounts, got %v", extMountPaths)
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
	np := k.buildNetworkPolicy(w, "airlock-mcp-mongo", 8080, map[string]string{"app": "airlock"})
	egress := np.Spec.Egress
	if len(egress) != 4 {
		t.Fatalf("expected 4 egress rules (DNS, public, 2 allowlist), got %d", len(egress))
	}

	dns := egress[0].To[0]
	if dns.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"] != "kube-system" {
		t.Fatalf("DNS namespaceSelector: %+v", dns.NamespaceSelector)
	}
	if dns.PodSelector.MatchLabels["k8s-app"] != "kube-dns" {
		t.Fatalf("DNS podSelector: %+v", dns.PodSelector)
	}

	ipv6 := egress[1].To[1].IPBlock
	if ipv6.CIDR != "::/0" || !reflect.DeepEqual(ipv6.Except, []string{"fc00::/7", "fe80::/10", "::1/128", "fd00:ec2::254/128", "64:ff9b::/96"}) {
		t.Fatalf("IPv6 public rule: %+v", ipv6)
	}

	// Verify 100.64.0.0/10 is included in the default except list.
	publicRule := egress[1].To[0].IPBlock
	hasCGNAT := false
	for _, c := range publicRule.Except {
		if c == "100.64.0.0/10" {
			hasCGNAT = true
		}
	}
	if !hasCGNAT {
		t.Fatalf("expected 100.64.0.0/10 in except list, got %v", publicRule.Except)
	}

	// Verify 10.10.1.20:27017 rule.
	r1 := egress[2]
	if r1.To[0].IPBlock.CIDR != "10.10.1.20/32" {
		t.Fatalf("rule 1 cidr = %q, want 10.10.1.20/32", r1.To[0].IPBlock.CIDR)
	}
	if len(r1.Ports) != 1 || *r1.Ports[0].Protocol != corev1.ProtocolTCP || *r1.Ports[0].Port != intstr.FromInt32(27017) {
		t.Fatalf("rule 1 ports = %+v, want TCP 27017", r1.Ports)
	}

	// Verify 10.10.2.0/24 rule (no port restriction).
	r2 := egress[3]
	if r2.To[0].IPBlock.CIDR != "10.10.2.0/24" {
		t.Fatalf("rule 2 cidr = %q, want 10.10.2.0/24", r2.To[0].IPBlock.CIDR)
	}
	if len(r2.Ports) != 0 {
		t.Fatalf("rule 2 should not set ports, got %+v", r2.Ports)
	}
}

func TestK8sDriverInformerWatchStatus(t *testing.T) {
	cs := fake.NewClientset()
	k := newTestK8sDriver(cs, nil)
	k.startPodInformer()
	defer func() { _ = k.Close() }()

	deadline := time.Now().Add(3 * time.Second)
	for !k.podSynced.Load() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for pod informer cache sync")
		}
		time.Sleep(10 * time.Millisecond)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Record actions after initial informer sync.
	actionsBefore := len(cs.Actions())
	t0 := time.Now().UTC()
	pod1 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "airlock-mcp-demo-1",
			Namespace:         "airlock",
			CreationTimestamp: metav1.NewTime(t0),
			Labels: map[string]string{
				k8sManagedByLabel: k8sManagedByValue,
				k8sPartOfLabel:    k8sPartOfValue,
				k8sUpstreamLabel:  "demo",
			},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name: "mcp",
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{Reason: "Pulling"},
				},
			}},
		},
	}
	if _, err := cs.CoreV1().Pods("airlock").Create(ctx, pod1, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create pod1: %v", err)
	}

	waitForPhase := func(want string) {
		t.Helper()
		end := time.Now().Add(3 * time.Second)
		for time.Now().Before(end) {
			if st := k.Status(ctx); st["demo"].Phase == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for phase %q, got %+v", want, k.Status(ctx)["demo"])
	}

	waitForPhase("pulling")

	pod1.Status.ContainerStatuses[0].Ready = true
	pod1.Status.ContainerStatuses[0].State = corev1.ContainerState{}
	if _, err := cs.CoreV1().Pods("airlock").Update(ctx, pod1, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update pod1: %v", err)
	}
	waitForPhase("ready")

	// A newer pod in backoff should take precedence over pod1.
	pod2 := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "airlock-mcp-demo-2",
			Namespace:         "airlock",
			CreationTimestamp: metav1.NewTime(t0.Add(10 * time.Second)),
			Labels: map[string]string{
				k8sManagedByLabel: k8sManagedByValue,
				k8sPartOfLabel:    k8sPartOfValue,
				k8sUpstreamLabel:  "demo",
			},
		},
		Status: corev1.PodStatus{
			ContainerStatuses: []corev1.ContainerStatus{{
				Name:         "mcp",
				RestartCount: 2,
				State: corev1.ContainerState{
					Waiting: &corev1.ContainerStateWaiting{Reason: "CrashLoopBackOff", Message: "boom"},
				},
			}},
		},
	}
	if _, err := cs.CoreV1().Pods("airlock").Create(ctx, pod2, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create pod2: %v", err)
	}
	waitForPhase("backoff")

	// Verify Status() served from Informer cache without issuing List calls on pods.
	for _, act := range cs.Actions()[actionsBefore:] {
		if act.GetVerb() == "list" && act.GetResource().Resource == "pods" {
			t.Fatalf("unexpected List Pods API call during Watch-backed Status(): %+v", act)
		}
	}
}

func TestK8sDriverLogsFromRingAndFallback(t *testing.T) {
	cs := fake.NewClientset(&corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "airlock-mcp-other-pod-1",
			Namespace: "airlock",
			Labels: map[string]string{
				k8sManagedByLabel: k8sManagedByValue,
				k8sPartOfLabel:    k8sPartOfValue,
				k8sUpstreamLabel:  "other",
			},
		},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning,
		},
	})
	k := newTestK8sDriver(cs, nil)
	defer func() { _ = k.Close() }()

	ring := NewStderrRing()
	t1 := time.Date(2026, 12, 24, 12, 0, 1, 0, time.UTC)
	t2 := time.Date(2026, 12, 24, 12, 0, 2, 0, time.UTC)
	ring.Push(t1, "first line")
	ring.Push(t2, "second line")

	stream := &podLogStream{
		podName: "airlock-mcp-mongo-pod-1",
		ring:    ring,
	}
	stream.connected.Store(true)
	k.mu.Lock()
	k.logStreams["mongo"] = stream
	k.mu.Unlock()

	ctx := context.Background()
	all, err := k.Logs(ctx, "mongo", 0)
	if err != nil {
		t.Fatalf("Logs(0): %v", err)
	}
	if len(all.Lines) != 2 || all.Lines[0].Line != "first line" || all.Lines[1].Line != "second line" {
		t.Fatalf("unexpected ring logs: %+v", all)
	}
	delta, err := k.Logs(ctx, "mongo", all.Lines[0].Seq)
	if err != nil {
		t.Fatalf("Logs(sinceSeq): %v", err)
	}
	if len(delta.Lines) != 1 || delta.Lines[0].Line != "second line" {
		t.Fatalf("unexpected delta logs: %+v", delta)
	}

	// Fallback path when no connected log stream exists.
	if _, err := k.Logs(ctx, "other", 0); err != nil {
		t.Fatalf("Logs fallback: %v", err)
	}
}

func TestK8sDriverNonLeaderUpdatesLocalRoutes(t *testing.T) {
	cs := fake.NewClientset()
	k := newTestK8sDriver(cs, nil)
	k.leaderElection = true
	// isLeader defaults to false; ensureLeader returns (false, nil) when lease is held by another replica.
	defer func() { _ = k.Close() }()

	w := controlplane.RunnerWorkload{
		Name:         "http-mcp",
		Image:        "ghcr.io/example/mcp:v1",
		PinnedDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Port:         8080,
		Path:         "/mcp",
	}
	if err := k.Reconcile(t.Context(), []controlplane.RunnerWorkload{w}); err != nil {
		t.Fatalf("non-leader Reconcile: %v", err)
	}
	k.mu.RLock()
	port := k.desiredPort["http-mcp"]
	path := k.desiredPath["http-mcp"]
	k.mu.RUnlock()
	if port != 8080 || path != "/mcp" {
		t.Fatalf("non-leader did not update local routes: port=%d path=%q", port, path)
	}
}

func TestK8sDriverUpsertPreservesServiceClusterIP(t *testing.T) {
	cs := fake.NewClientset()
	k := newTestK8sDriver(cs, nil)
	defer func() { _ = k.Close() }()

	ctx := context.Background()
	w := controlplane.RunnerWorkload{
		Name:         "http-mcp",
		Image:        "ghcr.io/example/mcp:v1",
		PinnedDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Port:         8080,
		Network:      "isolated",
		SpecHash:     "hash-1",
		Env:          map[string]string{"KEY": "v1"},
	}
	if err := k.Reconcile(ctx, []controlplane.RunnerWorkload{w}); err != nil {
		t.Fatalf("first Reconcile: %v", err)
	}

	svc, err := cs.CoreV1().Services("airlock").Get(ctx, "airlock-mcp-http-mcp", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get service: %v", err)
	}
	svc.Spec.ClusterIP = "10.96.0.42"
	svc.Spec.ClusterIPs = []string{"10.96.0.42"}
	if _, err := cs.CoreV1().Services("airlock").Update(ctx, svc, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("Update service ClusterIP: %v", err)
	}

	w.SpecHash = "hash-2"
	w.Env = map[string]string{"KEY": "v2"}
	if err := k.Reconcile(ctx, []controlplane.RunnerWorkload{w}); err != nil {
		t.Fatalf("second Reconcile: %v", err)
	}

	updatedSvc, err := cs.CoreV1().Services("airlock").Get(ctx, "airlock-mcp-http-mcp", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get updated service: %v", err)
	}
	if updatedSvc.Spec.ClusterIP != "10.96.0.42" {
		t.Fatalf("ClusterIP = %q, want 10.96.0.42", updatedSvc.Spec.ClusterIP)
	}

	updatedSec, err := cs.CoreV1().Secrets("airlock").Get(ctx, "airlock-mcp-http-mcp", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get updated secret: %v", err)
	}
	if updatedSec.Annotations[k8sSpecHashAnnot] != "hash-2" {
		t.Fatalf("SpecHash = %q, want hash-2", updatedSec.Annotations[k8sSpecHashAnnot])
	}
}

func TestK8sDriverImagePullSecrets(t *testing.T) {
	cs := fake.NewClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "reg-cred",
			Namespace: "airlock",
		},
		Type: corev1.SecretTypeDockerConfigJson,
		Data: map[string][]byte{
			corev1.DockerConfigJsonKey: []byte(`{"auths":{"ghcr.io":{"username":"bot","password":"secret"}}}`),
		},
	})
	k := newTestK8sDriver(cs, nil)
	defer func() { _ = k.Close() }()

	ctx := context.Background()
	w := controlplane.RunnerWorkload{
		Name:         "priv",
		Image:        "ghcr.io/example/priv:v1",
		PinnedDigest: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		Port:         8080,
		Network:      "isolated",
	}

	// Empty imagePullSecrets: 0 K8s API calls and no PodSpec.ImagePullSecrets.
	auths := k.loadPullSecretAuths(ctx)
	if len(auths.Auths) != 0 {
		t.Fatalf("expected empty auths, got %+v", auths.Auths)
	}
	if len(cs.Actions()) != 0 {
		t.Fatalf("expected 0 K8s API calls when imagePullSecrets is empty, got %d", len(cs.Actions()))
	}
	dep := k.buildDeployment(w, "airlock-mcp-priv", w.Image+"@"+w.PinnedDigest, 8080, controlplane.RunnerImageMeta{}, map[string]string{k8sUpstreamLabel: "priv"})
	if len(dep.Spec.Template.Spec.ImagePullSecrets) != 0 {
		t.Fatalf("expected no ImagePullSecrets, got %+v", dep.Spec.Template.Spec.ImagePullSecrets)
	}

	// Configured imagePullSecrets: Get by name only (no List) and populate PodSpec.
	k.imagePullSecrets = normalizePullSecrets([]string{" reg-cred ", "reg-cred", "missing-cred"})
	auths = k.loadPullSecretAuths(ctx)
	user, pass, ok := auths.credentialsFor("ghcr.io")
	if !ok || user != "bot" || pass != "secret" {
		t.Fatalf("credentialsFor(ghcr.io) = (%q, %q, %v), want (bot, secret, true)", user, pass, ok)
	}
	for _, act := range cs.Actions() {
		if act.GetVerb() == "list" {
			t.Fatalf("unexpected list action: %+v", act)
		}
	}

	dep = k.buildDeployment(w, "airlock-mcp-priv", w.Image+"@"+w.PinnedDigest, 8080, controlplane.RunnerImageMeta{}, map[string]string{k8sUpstreamLabel: "priv"})
	if len(dep.Spec.Template.Spec.ImagePullSecrets) != 2 ||
		dep.Spec.Template.Spec.ImagePullSecrets[0].Name != "reg-cred" ||
		dep.Spec.Template.Spec.ImagePullSecrets[1].Name != "missing-cred" {
		t.Fatalf("unexpected PodSpec.ImagePullSecrets: %+v", dep.Spec.Template.Spec.ImagePullSecrets)
	}
}
