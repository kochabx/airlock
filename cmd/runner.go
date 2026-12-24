package cmd

import (
	"log/slog"
	"os"

	"github.com/kochabx/airlock/internal/runner"
	"github.com/spf13/cobra"
)

func runnerCommand(logger *slog.Logger) *cobra.Command {
	var opts runner.DriverOptions
	var srvCfg runner.ServerConfig

	cmd := &cobra.Command{
		Use:   "runner",
		Short: "Run the decoupled MCP container execution plane (Docker/Podman or Kubernetes)",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if srvCfg.Token == "" {
				srvCfg.Token = os.Getenv("AIRLOCK_RUNNER_TOKEN")
			}
			srvCfg.Logger = logger
			drv, err := runner.NewDriver(opts)
			if err != nil {
				return err
			}
			return runner.Serve(c.Context(), srvCfg, drv)
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.Driver, "driver", "auto", "Container driver: auto, docker, or kubernetes")
	f.StringVar(&srvCfg.Listen, "listen", "127.0.0.1:8443", "Listen address for runner HTTP/HTTPS server")
	f.StringVar(&srvCfg.Token, "token", "", "Bearer token for runner API authentication (default $AIRLOCK_RUNNER_TOKEN)")
	f.StringVar(&srvCfg.TLSCert, "tls-cert", "", "TLS server certificate file")
	f.StringVar(&srvCfg.TLSKey, "tls-key", "", "TLS server private key file")
	f.StringVar(&srvCfg.TLSCA, "tls-ca", "", "Optional CA bundle for mTLS client verification")
	f.StringVar(&opts.DockerSocket, "docker-socket", "", "Docker/Podman socket path or endpoint")
	f.StringVar(&opts.Namespace, "namespace", "", "Kubernetes target namespace for MCP workloads")
	f.StringVar(&opts.BridgeImage, "bridge-image", "", "Kubernetes initContainer image providing /usr/local/bin/airlock")
	f.StringVar(&opts.RuntimeClassName, "runtime-class", "", "Optional Kubernetes runtimeClassName (e.g. gvisor, kata)")
	f.StringVar(&opts.ClusterDomain, "cluster-domain", "cluster.local", "Kubernetes cluster DNS domain")
	f.StringSliceVar(&opts.ImagePullSecrets, "image-pull-secrets", nil, "Kubernetes imagePullSecrets names for MCP workloads and OCI registry auth")
	f.BoolVar(&opts.LeaderElection, "leader-election", false, "Enable Kubernetes Lease leader election for HA runner replicas")
	f.StringVar(&opts.LeaseName, "lease-name", "airlock-runner-leader", "Kubernetes Lease name for leader election")
	return cmd
}

func stdioBridgeCommand(logger *slog.Logger) *cobra.Command {
	var listen string
	var tokenEnv string

	cmd := &cobra.Command{
		Use:   "stdio-bridge -- <command> [args...]",
		Short: "Bridge a local stdio MCP server to Streamable HTTP",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			var token string
			if tokenEnv != "" {
				token = os.Getenv(tokenEnv)
			}
			return runner.ServeProcessBridge(c.Context(), listen, token, args, logger)
		},
	}
	cmd.Flags().StringVar(&listen, "listen", ":8080", "Listen address for Streamable HTTP")
	cmd.Flags().StringVar(&tokenEnv, "auth-token-env", runner.EnvBridgeToken, "Environment variable holding Bearer token")
	return cmd
}
