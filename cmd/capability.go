package cmd

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	"airlock/internal/app"
	"airlock/internal/controlplane"

	"github.com/spf13/cobra"
)

func capabilityCommand(path *string, logger *slog.Logger) *cobra.Command {
	root := &cobra.Command{Use: "capability", Aliases: []string{"cap"}, Short: "Inspect exposed capabilities"}
	root.AddCommand(&cobra.Command{
		Use: "pin", Short: "Print current downstream descriptor fingerprints for schema_sha256", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			pins, err := app.Fingerprints(cmd.Context(), cfg)
			for _, p := range pins {
				state := "pinned"
				switch {
				case p.Configured == "":
					state = "unpinned"
				case p.Configured != p.SHA256:
					state = "CHANGED"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s/%s\t%s\t%s\n", p.Tool, p.Server, p.Downstream, p.SHA256, state)
			}
			return err
		},
	})
	var write, diffOnly bool
	sync := &cobra.Command{
		Use: "sync", Short: "Discover downstream tools matched by rules and update capabilities.lock.yaml", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if *path == "" {
				return fmt.Errorf("set AIRLOCK_CONFIG or --config")
			}
			cfg, err := controlplane.LoadWith(*path, controlplane.LoadOptions{SkipLock: true})
			if err != nil {
				return err
			}
			if len(cfg.Rules) == 0 {
				return fmt.Errorf("capabilities file has no rules to sync")
			}
			next, err := app.SyncLock(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			previous, err := controlplane.ReadLock(cfg.CapabilitiesLockFile)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(cmd.ErrOrStderr(), "existing lock ignored: %v\n", err)
				previous = nil
			}
			changes := controlplane.DiffLocks(previous, next)
			for _, line := range changes {
				fmt.Fprintln(cmd.OutOrStdout(), line)
			}
			if len(changes) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "lock is up to date")
				return nil
			}
			if diffOnly || !write {
				fmt.Fprintf(cmd.OutOrStdout(), "%d changes; review them and rerun with --write to update %s\n", len(changes), cfg.CapabilitiesLockFile)
				if diffOnly {
					return fmt.Errorf("tools lock is out of date")
				}
				return nil
			}
			if err := controlplane.WriteLock(cfg.CapabilitiesLockFile, next); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "wrote %s\n", cfg.CapabilitiesLockFile)
			return err
		},
	}
	sync.Flags().BoolVar(&write, "write", false, "Write the new lock file")
	sync.Flags().BoolVar(&diffOnly, "diff", false, "Only report changes; exit non-zero when the lock is out of date (CI)")
	root.AddCommand(sync)
	return root
}
