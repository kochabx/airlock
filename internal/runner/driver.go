package runner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"github.com/kochabx/airlock/internal/broker/controlplane"
)

const (
	DriverDocker     = "docker"
	DriverKubernetes = "kubernetes"

	defaultMaxWorkloads = 64
)

// DriverOptions configures a runner execution driver.
type DriverOptions struct {
	Driver           string // auto | docker | kubernetes
	DockerSocket     string // optional override for docker/podman socket
	Namespace        string // kubernetes target namespace (defaults to in-cluster namespace)
	BridgeImage      string // kubernetes initContainer image containing /usr/local/bin/airlock
	RuntimeClassName string // kubernetes optional runtimeClassName (e.g. gvisor, kata)
	ClusterDomain    string   // kubernetes cluster DNS suffix (default cluster.local)
	ImagePullSecrets []string // kubernetes imagePullSecrets names for workloads and OCI auth
	LeaderElection   bool
	LeaseName        string
}

// Driver abstracts container workload execution for airlock runner.
type Driver interface {
	Name() string
	Capabilities(ctx context.Context) controlplane.RunnerCapabilities
	ResolveImage(ctx context.Context, image string) (controlplane.RunnerImageMeta, error)
	Reconcile(ctx context.Context, workloads []controlplane.RunnerWorkload) error
	Status(ctx context.Context) map[string]controlplane.UpstreamRuntimeState
	Logs(ctx context.Context, name string, sinceSeq uint64) (controlplane.RunnerLogs, error)
	Handler(ctx context.Context, name string) (http.Handler, error)
	Check(ctx context.Context) error
	Close() error
}

// NewDriver constructs the requested driver, or auto-detects kubernetes vs docker.
func NewDriver(opts DriverOptions) (Driver, error) {
	driver := opts.Driver
	if driver == "" || driver == "auto" {
		detected, err := detectDriver(opts)
		if err != nil {
			return nil, err
		}
		driver = detected
	}
	switch driver {
	case DriverDocker:
		return newDockerDriver(opts)
	case DriverKubernetes:
		return newK8sDriver(opts)
	default:
		return nil, fmt.Errorf("unsupported runner driver %q (expected auto, docker, or kubernetes)", driver)
	}
}

func detectDriver(opts DriverOptions) (string, error) {
	if os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		if _, err := os.Stat(k8sTokenPath); err == nil {
			return DriverKubernetes, nil
		}
	}
	if sock := resolveDockerSocket(opts.DockerSocket); sock != "" {
		return DriverDocker, nil
	}
	return "", errors.New("could not auto-detect runner driver: neither Kubernetes in-cluster credentials nor Docker/Podman socket found")
}

func resolveDockerSocket(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if env := os.Getenv("AIRLOCK_DOCKER_SOCKET"); env != "" {
		return env
	}
	if env := os.Getenv("DOCKER_HOST"); env != "" {
		return env
	}
	candidates := []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/run/podman/podman.sock",
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		candidates = append(candidates,
			filepath.Join(xdg, "docker.sock"),
			filepath.Join(xdg, "podman", "podman.sock"),
		)
	}
	for _, p := range candidates {
		//nolint:gosec // Checks operator-configured local container socket paths.
		if info, err := os.Stat(p); err == nil && info.Mode()&os.ModeSocket != 0 {
			return "unix://" + p
		}
	}
	return ""
}
