package runner

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

var validWorkloadName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

const (
	//nolint:gosec // Filesystem location of the projected service-account token.
	k8sTokenPath       = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	k8sCAPath          = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
	k8sNamespacePath   = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
	k8sManagedByLabel  = "app.kubernetes.io/managed-by"
	k8sManagedByValue  = "airlock-runner"
	k8sPartOfLabel     = "app.kubernetes.io/part-of"
	k8sPartOfValue     = "airlock-mcp"
	k8sUpstreamLabel   = "airlock.io/upstream"
	k8sSpecHashAnnot   = "airlock.io/spec-hash"
	// EnvBridgeToken is the default environment variable and Secret key holding the bridge Bearer token.
	EnvBridgeToken     = "AIRLOCK_BRIDGE_TOKEN"
	k8sBridgeTokenKey  = EnvBridgeToken
	defaultBridgeImage = "ghcr.io/kochabx/airlock:latest"
)

type k8sDriver struct {
	apiServer        string
	tokenFile        string
	token            string
	tokenReadAt      time.Time
	namespace        string
	runnerNamespace  string
	bridgeImage      string
	runtimeClassName string
	clusterDomain    string
	leaderElection   bool
	leaseName        string
	holderID         string

	client    *http.Client
	ociClient *http.Client
	ociScheme string

	mu          sync.RWMutex
	imageCache  map[string]controlplane.RunnerImageMeta
	bridgeToks  map[string]string
	desiredPort map[string]int
	desiredPath map[string]string
	proxies     map[string]http.Handler
	leaseCancel context.CancelFunc
	leaseWG     sync.WaitGroup
	closed      bool
}

func newK8sDriver(opts DriverOptions) (*k8sDriver, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" {
		return nil, errors.New("KUBERNETES_SERVICE_HOST is not set")
	}
	if port == "" {
		port = "443"
	}
	tokBytes, err := os.ReadFile(k8sTokenPath)
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount token: %w", err)
	}
	caBytes, err := os.ReadFile(k8sCAPath)
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, errors.New("invalid serviceaccount CA bundle")
	}
	namespaceBytes, err := os.ReadFile(k8sNamespacePath)
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount namespace: %w", err)
	}
	runnerNamespace := strings.TrimSpace(string(namespaceBytes))
	if runnerNamespace == "" {
		return nil, errors.New("serviceaccount namespace is empty")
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

	return &k8sDriver{
		apiServer:        fmt.Sprintf("https://%s:%s", host, port),
		tokenFile:        k8sTokenPath,
		token:            strings.TrimSpace(string(tokBytes)),
		tokenReadAt:      time.Now(),
		namespace:        ns,
		runnerNamespace:  runnerNamespace,
		bridgeImage:      bridgeImg,
		runtimeClassName: opts.RuntimeClassName,
		clusterDomain:    domain,
		leaderElection:   opts.LeaderElection,
		leaseName:        lease,
		holderID:         holder,
		client: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        128,
				MaxIdleConnsPerHost: 64,
				IdleConnTimeout:     90 * time.Second,
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					RootCAs:    pool,
				},
			},
		},
		ociClient: &http.Client{
			Timeout:       30 * time.Second,
			Transport:     netguard.NewTransport(netguard.TransportOptions{DenyPrivate: true}),
			CheckRedirect: netguard.NoRedirect,
		},
		ociScheme:   "https",
		imageCache:  make(map[string]controlplane.RunnerImageMeta),
		bridgeToks:  make(map[string]string),
		desiredPort: make(map[string]int),
		desiredPath: make(map[string]string),
		proxies:     make(map[string]http.Handler),
	}, nil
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
	path := fmt.Sprintf("/api/v1/namespaces/%s/pods?limit=1", url.PathEscape(k.namespace))
	_, status, err := k.k8sDo(ctx, http.MethodGet, path, nil)
	if err != nil {
		return fmt.Errorf("k8s api check: %w", err)
	}
	if status >= 300 {
		return fmt.Errorf("k8s api check returned HTTP %d", status)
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

	if k.leaderElection {
		isLeader, err := k.acquireLease(ctx)
		if err != nil || !isLeader {
			return err
		}
		k.renewLease(ctx)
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
	secretObj := k.buildSecretManifest(w, resName, labels, bridgeToken)
	if err := k.upsert(ctx, fmt.Sprintf("/api/v1/namespaces/%s/secrets", url.PathEscape(k.namespace)), resName, secretObj); err != nil {
		return err
	}

	port := w.Port
	if port == 0 {
		port = 8080
	}
	deployObj := k.buildDeploymentManifest(w, resName, pinnedRef, port, meta, labels)
	if err := k.upsert(ctx, fmt.Sprintf("/apis/apps/v1/namespaces/%s/deployments", url.PathEscape(k.namespace)),
		resName, deployObj); err != nil {
		return err
	}

	svcObj := k.buildServiceManifest(resName, port, labels)
	if err := k.upsert(ctx, fmt.Sprintf("/api/v1/namespaces/%s/services", url.PathEscape(k.namespace)), resName, svcObj); err != nil {
		return err
	}

	npObj := k.buildNetworkPolicyManifest(w, resName, port, labels)
	return k.upsert(ctx, fmt.Sprintf("/apis/networking.k8s.io/v1/namespaces/%s/networkpolicies",
		url.PathEscape(k.namespace)), resName, npObj)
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
	if k.leaseCancel != nil {
		k.leaseCancel()
	}
	k.mu.Unlock()
	k.leaseWG.Wait()
	k.client.CloseIdleConnections()
	if k.ociClient != nil {
		k.ociClient.CloseIdleConnections()
	}
	return nil
}
