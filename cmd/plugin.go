package cmd

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/plugin"

	"github.com/spf13/cobra"
)

func pluginCommand(path *string, logger *slog.Logger) *cobra.Command {
	root := &cobra.Command{Use: "plugin", Short: "Install and inspect gateway plugins"}
	root.AddCommand(
		pluginInstallCommand(path, "install", false),
		pluginInstallCommand(path, "upgrade", true),
		pluginUninstallCommand(path),
	)
	root.AddCommand(pluginListCommand(path), pluginKeygenCommand(), pluginSignCommand())
	for _, action := range []string{"validate", "status"} {
		root.AddCommand(&cobra.Command{
			Use: action, Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				cfg, err := loadConfig(path)
				if err != nil {
					return err
				}
				if action == "status" {
					if err := app.CheckPlugins(cmd.Context(), cfg, &audit.JSONL{Writer: io.Discard}, logger); err != nil {
						return err
					}
					_, err = fmt.Fprintln(cmd.OutOrStdout(), "plugin startup and reconciliation passed")
					return err
				}
				_, plugins, err := app.ApplyPlugins(cfg)
				if err != nil {
					return err
				}
				if _, err := plugin.CompilePolicies(cmd.Context(), plugins); err != nil {
					return err
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%d enabled plugin manifests validated\n", len(plugins))
				return err
			},
		})
	}
	return root
}

// pluginInstallCommand installs or atomically upgrades a plugin from a local
// directory or archive, an https:// archive or github:<owner>/<repo>@<tag>.
func pluginInstallCommand(path *string, action string, upgrade bool) *cobra.Command {
	var sha string
	short := "Install a plugin artifact"
	if upgrade {
		short = "Atomically replace an installed plugin; the old version is kept on any failure"
	}
	cmd := &cobra.Command{
		Use: action + " <directory|archive.tar.gz|https://...tar.gz|github:owner/repo@tag>", Short: short, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			verify, err := app.PluginVerifier(cfg.Plugins)
			if err != nil {
				return err
			}
			source, cleanup, err := plugin.Resolve(
				cmd.Context(),
				args[0],
				verify != nil,
				plugin.FetchOptions{SHA256: sha},
			)
			if err != nil {
				return err
			}
			defer cleanup()
			run, verb := plugin.Install, "Installed"
			if upgrade {
				run, verb = plugin.Upgrade, "Upgraded"
			}
			name, err := run(cmd.Context(), cfg.Plugins.Directory, source, verify, controlplane.Decode)
			if err != nil {
				return err
			}
			if upgrade {
				_, err = fmt.Fprintf(
					cmd.OutOrStdout(),
					"%s %s. Sync the configuration or restart the gateway to load the new version.\n",
					verb,
					name,
				)
			} else {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s %s. Configure plugins.items and exports.yaml before use.\n", verb, name)
			}
			return err
		},
	}
	cmd.Flags().
		StringVar(&sha, "sha256", "", "Expected SHA-256 of the archive (required for remote sources without plugins.publicKeyFile)")
	return cmd
}

func pluginUninstallCommand(path *string) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use: "uninstall <name>", Short: "Remove an installed plugin (refuses plugins still enabled in plugins.items)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			if err := plugin.Uninstall(cfg.Plugins.Directory, args[0], cfg.Plugins.EnabledNames(), force); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Uninstalled %s.\n", args[0])
			return err
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "Remove the plugin even though plugins.items still enables it")
	return cmd
}

func pluginListCommand(path *string) *cobra.Command {
	var installed bool
	command := &cobra.Command{
		Use: "list", Short: "List gateway plugins", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			if installed {
				entries, err := plugin.ListInstalled(app.PluginSettings(cfg.Plugins))
				if err != nil {
					return err
				}
				for _, entry := range entries {
					state := "disabled"
					if entry.Enabled {
						state = "enabled"
					}
					if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\n", entry.Name, entry.Kind, state); err != nil {
						return err
					}
				}
				return nil
			}
			_, entries, err := app.ApplyPlugins(cfg)
			if err != nil {
				return err
			}
			for _, entry := range entries {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\tenabled\n", entry.Metadata.Name, entry.Metadata.Kind); err != nil {
					return err
				}
			}
			return nil
		},
	}
	command.Flags().BoolVar(&installed, "installed", false, "List local plugins, including disabled ones")
	return command
}

func pluginKeygenCommand() *cobra.Command {
	var algorithm, dir string
	cmd := &cobra.Command{
		Use: "keygen", Short: "Create a plugin signing key pair", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			public, private, err := plugin.GenerateKey(algorithm)
			if err != nil {
				return err
			}
			base := filepath.Join(dir, "plugin."+algorithm)
			//nolint:gosec // G306: Ed25519 public key is non-secret
			if err := os.WriteFile(base+".pub", []byte(public), 0o644); err != nil {
				return err
			}
			if err := os.WriteFile(base+".key", []byte(private), 0o600); err != nil {
				return err
			}
			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"wrote %s.pub (set plugins.publicKeyFile) and %s.key (keep offline)\n",
				base,
				base,
			)
			return err
		},
	}
	cmd.Flags().StringVar(&algorithm, "algorithm", plugin.AlgorithmEd25519, "ed25519 or ml-dsa-65")
	cmd.Flags().StringVar(&dir, "out-dir", ".", "Directory for the key files")
	return cmd
}

func pluginSignCommand() *cobra.Command {
	var keyFile string
	cmd := &cobra.Command{
		Use: "sign <plugin-directory>", Short: "Write plugin.sig for a plugin directory (sign before packaging)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			//nolint:gosec // G304: CLI-supplied signing key file path
			key, err := os.ReadFile(keyFile)
			if err != nil {
				return err
			}
			if err := plugin.Sign(args[0], string(key), controlplane.Decode); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "wrote %s\n", filepath.Join(args[0], plugin.SignatureFile))
			return err
		},
	}
	cmd.Flags().StringVar(&keyFile, "key", "", "Private key from `plugin keygen`")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}
