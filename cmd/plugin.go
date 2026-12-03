package cmd

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"airlock/internal/app"
	"airlock/internal/audit"
	"airlock/internal/controlplane"
	"airlock/internal/plugin"

	"github.com/spf13/cobra"
)

func pluginCommand(path *string, logger *slog.Logger) *cobra.Command {
	root := &cobra.Command{Use: "plugin", Short: "Install and inspect gateway plugins"}
	root.AddCommand(&cobra.Command{
		Use: "install <directory|archive.tar.gz>", Short: "Install a local plugin artifact", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			verify, err := app.PluginVerifier(cfg.Plugins)
			if err != nil {
				return err
			}
			name, err := plugin.Install(cmd.Context(), cfg.Plugins.Directory, args[0], verify, controlplane.Decode)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Installed %s. Configure plugins.enabled, grant, and capabilities.yaml before use.\n", name)
			return err
		},
	})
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
			if err := os.WriteFile(base+".pub", []byte(public), 0o644); err != nil {
				return err
			}
			if err := os.WriteFile(base+".key", []byte(private), 0o600); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "wrote %s.pub (set plugins.publicKeyFile) and %s.key (keep offline)\n", base, base)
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
