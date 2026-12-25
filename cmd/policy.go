package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/app/policyops"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/dataplane/policy"

	"github.com/spf13/cobra"
)

func policyCommand(path *string, logger *slog.Logger) *cobra.Command {
	root := &cobra.Command{Use: "policy", Short: "Test, build, serve and compare OPA policy"}
	root.AddCommand(policyServeCommand(logger))
	root.AddCommand(&cobra.Command{
		Use: "test [dir...]", Short: "Run *_test.rego suites (CI gate)",
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				args = []string{"."}
			}
			report, err := policy.RunTests(cmd.Context(), args...)
			fmt.Fprint(cmd.OutOrStdout(), report)
			return err
		},
	})
	var dir, key, out, revision, mldsaKey string
	build := &cobra.Command{
		Use: "build", Short: "Build a signed policy bundle", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			//nolint:gosec // G304: CLI-supplied signing key file path
			private, err := os.ReadFile(key)
			if err != nil {
				return err
			}
			var buffer bytes.Buffer
			if err := policy.BuildBundle(&buffer, dir, string(private), revision, controlplane.Decode); err != nil {
				return err
			}
			//nolint:gosec // G306: generated Rego policy file is non-secret
			if err := os.WriteFile(out, buffer.Bytes(), 0644); err != nil {
				return err
			}
			if mldsaKey == "" {
				return nil
			}
			//nolint:gosec // G304: CLI-supplied ML-DSA key file path
			seed, err := os.ReadFile(mldsaKey)
			if err != nil {
				return err
			}
			signature, err := policy.SignDetached(buffer.Bytes(), string(seed))
			if err != nil {
				return err
			}
			//nolint:gosec // G306: detached signature file is non-secret
			return os.WriteFile(out+".mldsa", []byte(signature+"\n"), 0644)
		},
	}
	build.Flags().StringVar(&dir, "dir", "policy", "Policy directory")
	build.Flags().StringVar(&key, "signing-key", "", "RSA private key (PEM)")
	build.Flags().StringVar(&out, "out", "bundle.tar.gz", "Output bundle")
	build.Flags().
		StringVar(&mldsaKey, "mldsa-key", "", "Also write a detached ML-DSA-65 signature (<out>.mldsa) with this private key file")
	build.Flags().StringVar(&revision, "revision", time.Now().UTC().Format("2006.01.02-150405"), "Bundle revision")
	root.AddCommand(build)
	var keyDir string
	mldsaKeygen := &cobra.Command{
		Use: "mldsa-keygen", Short: "Create an ML-DSA-65 key pair for bundle signatures", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			public, private, err := policy.GenerateMLDSAKey()
			if err != nil {
				return err
			}
			//nolint:gosec // G306: Ed25519/ML-DSA public key is non-secret
			if err := os.WriteFile(filepath.Join(keyDir, "bundle.mldsa.pub"), []byte(public+"\n"), 0o644); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(keyDir, "bundle.mldsa.key"), []byte(private+"\n"), 0o600)
		},
	}
	mldsaKeygen.Flags().StringVar(&keyDir, "out-dir", ".", "Directory for bundle.mldsa.pub and bundle.mldsa.key")
	root.AddCommand(mldsaKeygen)

	var candidate, input string
	shadow := &cobra.Command{
		Use: "shadow", Short: "Compare a candidate policy with the active one on recorded inputs", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			//nolint:gosec // G304: CLI-supplied input file path
			file, err := os.Open(input)
			if err != nil {
				return err
			}
			defer func() { _ = file.Close() }()
			var tools []string
			if store, closeStore, err := app.OpenCapabilities(cmd.Context(), cfg); err == nil {
				defer func() { _ = closeStore() }()
				if active, err := store.ListTools(cmd.Context(), "", "active"); err == nil {
					for _, t := range active {
						tools = append(tools, t.ExposedName)
					}
				}
			}
			return policyops.ShadowCompare(cmd.Context(), cfg, tools, candidate, file, cmd.OutOrStdout())
		},
	}
	shadow.Flags().StringVar(&candidate, "candidate", "", "Candidate policy directory")
	shadow.Flags().StringVar(&input, "input", "", "JSONL file of OPA input documents")
	root.AddCommand(shadow)
	return root
}

// policyServeCommand serves signed bundles from the configured policy directory.
func policyServeCommand(logger *slog.Logger) *cobra.Command {
	var dir, key, listen, mldsaKey string
	var notifyURL, tokenEnv, caFile string
	serve := &cobra.Command{
		Use: "serve", Short: "Serve signed policy bundles at /bundles/airlock.tar.gz", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			//nolint:gosec // G304: CLI-supplied signing key file path
			private, err := os.ReadFile(key)
			if err != nil {
				return err
			}
			var seed []byte
			if mldsaKey != "" {
				//nolint:gosec // G304: CLI-supplied ML-DSA key file path
				if seed, err = os.ReadFile(mldsaKey); err != nil {
					return err
				}
			}
			if notifyURL != "" && os.Getenv(tokenEnv) == "" {
				return fmt.Errorf("bundle notification requires %s", tokenEnv)
			}
			listener, err := (&net.ListenConfig{}).Listen(cmd.Context(), "tcp", listen)
			if err != nil {
				return err
			}
			defer listener.Close()
			publisher := policyops.BundleServer(dir, string(private), string(seed), logger)
			if notifyURL != "" {
				ctx, cancel := context.WithCancel(cmd.Context())
				done := make(chan struct{})
				client := apiClient{base: notifyURL, tokenEnv: tokenEnv, caFile: caFile, role: iam.RoleAdmin}
				go func() {
					defer close(done)
					publisher.WatchPublications(ctx, func(ctx context.Context) error {
						_, err := client.callContext(ctx, http.MethodPost, "/admin/sync", nil)
						return err
					})
				}()
				defer func() { cancel(); <-done }()
			}
			server := &http.Server{
				Addr: listen, Handler: publisher, ReadHeaderTimeout: serverGrace,
				ReadTimeout: serverGrace, WriteTimeout: time.Minute, IdleTimeout: 2 * time.Minute,
			}
			// Shutdown runs on cancellation or a listen error, and the
			// command returns only after in-flight requests drained.
			stopped, failed := make(chan error, 1), make(chan struct{})
			go func() {
				select {
				case <-cmd.Context().Done():
				case <-failed:
				}
				ctx, cancel := context.WithTimeout(context.Background(), serverGrace)
				defer cancel()
				err := server.Shutdown(ctx)
				if err != nil {
					// Shutdown gave up on a slow request: cut it off.
					err = errors.Join(err, server.Close())
				}
				stopped <- err
			}()
			if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
				close(failed)
				return errors.Join(err, <-stopped)
			}
			return <-stopped
		},
	}
	serve.Flags().StringVar(&dir, "dir", "policy", "Policy directory")
	serve.Flags().StringVar(&key, "signing-key", "", "RSA private key (PEM)")
	serve.Flags().
		StringVar(&mldsaKey, "mldsa-key", "", "Also serve a detached ML-DSA-65 signature at /bundles/airlock.tar.gz.mldsa")
	serve.Flags().StringVar(&listen, "listen", "127.0.0.1:8181", "Listen address")
	serve.Flags().StringVar(&notifyURL, "notify-url", os.Getenv("AIRLOCK_BUNDLE_NOTIFY_URL"), "Gateway management base URL for automatic publication notifications")
	serve.Flags().StringVar(&tokenEnv, "notify-token-env", "AIRLOCK_ADMIN_TOKEN", "Environment variable holding the gateway admin token")
	serve.Flags().StringVar(&caFile, "notify-ca-file", "", "CA bundle for the gateway management listener")
	return serve
}
