package runner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/netguard"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

var validWorkloadName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

const (
	//nolint:gosec // Filesystem location of the projected service-account token.
	k8sTokenPath       = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	k8sNamespacePath   = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
	k8sManagedByLabel  = "app.kubernetes.io/managed-by"
	k8sManagedByValue  = "airlock-runner"
	k8sPartOfLabel     = "app.kubernetes.io/part-of"
	k8sPartOfValue     = "airlock-mcp"
	k8sUpstreamLabel   = "airlock.io/upstream"
	k8sSpecHashAnnot   = "airlock.io/spec-hash"
	k8sManagedSelector = k8sManagedByLabel + "=" + k8sManagedByValue + "," + k8sPartOfLabel + "=" + k8sPartOfValue
	// EnvBridgeToken is the default environment variable and Secret key holding the bridge Bearer token.
	EnvBridgeToken     = "AIRLOCK_BRIDGE_TOKEN"
	k8sBridgeTokenKey  = EnvBridgeToken
	defaultBridgeImage = "ghcr.io/kochabx/airlock:latest"
)

type k8sDriver struct {
	clientset        kubernetes.Interface
	namespace        string
	runnerNamespace  string
	bridgeImage      string
	runtimeClassName string
	clusterDomain    string
	imagePullSecrets []string
	leaderElection   bool
	leaseName        string
	holderID         string

	ociClient *http.Client
	ociScheme string

	mu          sync.RWMutex
	imageCache  map[string]controlplane.RunnerImageMeta
	bridgeToks  map[string]string
	desiredPort map[string]int
	desiredPath map[string]string
	proxies     map[string]http.Handler
	logStreams  map[string]*podLogStream
	closed      bool

	bgCtx           context.Context
	bgCancel        context.CancelFunc
	bgWG            sync.WaitGroup
	podLister       corelisters.PodLister
	podSynced       atomic.Bool
	informerStarted atomic.Bool

	leaderOnce     sync.Once
	isLeader       atomic.Bool
	leaderObserved chan struct{}
}

func newK8sDriver(opts DriverOptions) (*k8sDriver, error) {
	cfg, runnerNamespace, err := loadKubeConfig()
	if err != nil {
		return nil, err
	}
	clientset, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("create kubernetes clientset: %w", err)
	}
	ns := opts.Namespace
	if ns == "" {
		ns = runnerNamespace
	}
	bridgeImg := opts.BridgeImage
	if bridgeImg == "" {
		bridgeImg = defaultBridgeImage
	}
	domain := opts.ClusterDomain
	if domain == "" {
		domain = "cluster.local"
	}
	holder, _ := os.Hostname()
	if holder == "" {
		holder = "airlock-runner-" + randomHex(4)
	}
	lease := opts.LeaseName
	if lease == "" {
		lease = "airlock-runner-leader"
	}

	bgCtx, bgCancel := context.WithCancel(context.Background())
	k := &k8sDriver{
		clientset:        clientset,
		namespace:        ns,
		runnerNamespace:  runnerNamespace,
		bridgeImage:      bridgeImg,
		runtimeClassName: opts.RuntimeClassName,
		clusterDomain:    domain,
		imagePullSecrets: normalizePullSecrets(opts.ImagePullSecrets),
		leaderElection:   opts.LeaderElection,
		leaseName:        lease,
		holderID:         holder,
		ociClient: &http.Client{
			Timeout:       defaultHTTPTimeout(),
			Transport:     netguard.NewTransport(netguard.TransportOptions{DenyPrivate: true}),
			CheckRedirect: netguard.NoRedirect,
		},
		ociScheme:      "https",
		imageCache:     make(map[string]controlplane.RunnerImageMeta),
		bridgeToks:     make(map[string]string),
		desiredPort:    make(map[string]int),
		desiredPath:    make(map[string]string),
		proxies:        make(map[string]http.Handler),
		logStreams:     make(map[string]*podLogStream),
		bgCtx:          bgCtx,
		bgCancel:       bgCancel,
		leaderObserved: make(chan struct{}),
	}
	k.startPodInformer()
	return k, nil
}

func normalizePullSecrets(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func loadKubeConfig() (*rest.Config, string, error) {
	cfg, err := rest.InClusterConfig()
	if err == nil {
		namespaceBytes, nsErr := os.ReadFile(k8sNamespacePath)
		if nsErr != nil {
			return nil, "", fmt.Errorf("read serviceaccount namespace: %w", nsErr)
		}
		runnerNamespace := strings.TrimSpace(string(namespaceBytes))
		if runnerNamespace == "" {
			return nil, "", errors.New("serviceaccount namespace is empty")
		}
		return cfg, runnerNamespace, nil
	}
	if !errors.Is(err, rest.ErrNotInCluster) {
		return nil, "", fmt.Errorf("load in-cluster config: %w", err)
	}
	kubeConfig := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{},
	)
	cfg, cfgErr := kubeConfig.ClientConfig()
	if cfgErr != nil {
		return nil, "", fmt.Errorf("load kubeconfig: %w", cfgErr)
	}
	runnerNamespace, _, nsErr := kubeConfig.Namespace()
	if nsErr != nil || runnerNamespace == "" {
		runnerNamespace = "default"
	}
	return cfg, runnerNamespace, nil
}

func (k *k8sDriver) Name() string { return DriverKubernetes }

func (k *k8sDriver) Capabilities(_ context.Context) controlplane.RunnerCapabilities {
	return controlplane.RunnerCapabilities{
		Driver:          DriverKubernetes,
		IsolatedNetwork: true,
		EgressAllow:     true,
		MaxWorkloads:    defaultMaxWorkloads,
	}
}

func (k *k8sDriver) Check(ctx context.Context) error {
	if _, err := k.clientset.CoreV1().Pods(k.namespace).List(ctx, metav1.ListOptions{Limit: 1}); err != nil {
		return fmt.Errorf("k8s api check: %w", err)
	}
	return nil
}

func (k *k8sDriver) ResolveImage(ctx context.Context, image string) (controlplane.RunnerImageMeta, error) {
	k.mu.RLock()
	if cached, ok := k.imageCache[image]; ok {
		k.mu.RUnlock()
		return cached, nil
	}
	k.mu.RUnlock()

	auths := k.loadPullSecretAuths(ctx)
	meta, err := resolveOCIImage(ctx, k.ociClient, k.ociScheme, image, auths)
	if err != nil {
		return controlplane.RunnerImageMeta{}, err
	}
	k.mu.Lock()
	if len(k.imageCache) > 256 {
		clear(k.imageCache)
	}
	k.imageCache[image] = meta
	if meta.Digest != "" {
		k.imageCache[pinnedImageRef(image, meta.Digest)] = meta
	}
	k.mu.Unlock()
	return meta, nil
}

func (k *k8sDriver) Reconcile(ctx context.Context, workloads []controlplane.RunnerWorkload) error {
	if err := validateWorkloads(workloads, true, k.Capabilities(ctx).EgressAllow); err != nil {
		return err
	}

	desired := make(map[string]controlplane.RunnerWorkload, len(workloads))
	for _, w := range workloads {
		desired[w.Name] = w
	}

	k.mu.Lock()
	for name := range k.desiredPort {
		if _, ok := desired[name]; !ok {
			delete(k.desiredPort, name)
			delete(k.desiredPath, name)
			delete(k.bridgeToks, name)
			delete(k.proxies, name)
		}
	}
	for _, w := range workloads {
		if k.desiredPort[w.Name] != w.Port || k.desiredPath[w.Name] != w.Path {
			delete(k.proxies, w.Name)
		}
		k.desiredPort[w.Name] = w.Port
		k.desiredPath[w.Name] = w.Path
	}
	k.mu.Unlock()

	if k.leaderElection {
		isLeader, err := k.ensureLeader(ctx)
		if err != nil || !isLeader {
			return err
		}
	}

	for _, w := range workloads {
		if err := k.reconcileOne(ctx, w); err != nil {
			return fmt.Errorf("reconcile %q: %w", w.Name, err)
		}
	}
	return k.cleanupRemoved(ctx, desired)
}

func (k *k8sDriver) reconcileOne(ctx context.Context, w controlplane.RunnerWorkload) error {
	var meta controlplane.RunnerImageMeta
	if w.PinnedDigest == "" || w.Port == 0 {
		m, err := k.ResolveImage(ctx, pinnedImageRef(w.Image, w.PinnedDigest))
		if err != nil {
			return fmt.Errorf("resolve image %q: %w", w.Image, err)
		}
		meta = m
	}
	digest := w.PinnedDigest
	if digest == "" {
		digest = meta.Digest
	}
	pinnedRef := pinnedImageRef(w.Image, digest)

	labels := map[string]string{
		k8sManagedByLabel: k8sManagedByValue,
		k8sPartOfLabel:    k8sPartOfValue,
		k8sUpstreamLabel:  w.Name,
	}
	resName := "airlock-mcp-" + w.Name

	var bridgeToken string
	if w.Port == 0 {
		var err error
		bridgeToken, err = k.getOrCreateBridgeToken(ctx, w.Name)
		if err != nil {
			return err
		}
	}
	if err := k.upsertSecret(ctx, k.buildSecret(w, resName, labels, bridgeToken)); err != nil {
		return err
	}

	port := w.Port
	if port == 0 {
		port = 8080
	}
	if err := k.upsertDeployment(ctx, k.buildDeployment(w, resName, pinnedRef, port, meta, labels)); err != nil {
		return err
	}
	if err := k.upsertService(ctx, k.buildService(resName, port, labels)); err != nil {
		return err
	}
	return k.upsertNetworkPolicy(ctx, k.buildNetworkPolicy(w, resName, port, labels))
}

func (k *k8sDriver) Handler(ctx context.Context, name string) (http.Handler, error) {
	if !validWorkloadName.MatchString(name) {
		return nil, controlplane.ErrUpstreamNotFound
	}
	k.mu.RLock()
	port, exists := k.desiredPort[name]
	path := k.desiredPath[name]
	cached := k.proxies[name]
	k.mu.RUnlock()
	if !exists {
		return nil, controlplane.ErrUpstreamNotFound
	}
	if cached != nil {
		return cached, nil
	}
	var tok string
	if port == 0 {
		port = 8080
		path = "/mcp"
		var err error
		tok, err = k.lookupBridgeToken(ctx, name)
		if err != nil {
			return nil, err
		}
	}
	h, err := newReverseProxy(fmt.Sprintf("http://airlock-mcp-%s.%s.svc.%s:%d", name, k.namespace, k.clusterDomain, port), path, tok)
	if err != nil {
		return nil, err
	}
	k.mu.Lock()
	if k.proxies == nil {
		k.proxies = make(map[string]http.Handler)
	}
	k.proxies[name] = h
	k.mu.Unlock()
	return h, nil
}

func (k *k8sDriver) Close() error {
	k.mu.Lock()
	k.closed = true
	if k.bgCancel != nil {
		k.bgCancel()
	}
	for _, s := range k.logStreams {
		if s.cancel != nil {
			s.cancel()
		}
	}
	clear(k.logStreams)
	k.mu.Unlock()

	k.bgWG.Wait()
	if k.ociClient != nil {
		k.ociClient.CloseIdleConnections()
	}
	return nil
}
