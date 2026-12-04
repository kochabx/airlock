package cmd

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"airlock/internal/app"
	"airlock/internal/controlplane"

	"github.com/spf13/cobra"
)

func exportsCommand(path *string, logger *slog.Logger) *cobra.Command {
	root := &cobra.Command{Use: "exports", Short: "Inspect exported tools and their upstream descriptors"}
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
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s/%s\t%s\t%s\n", p.Tool, p.Upstream, p.Downstream, p.SHA256, state)
			}
			return err
		},
	})
	var write, diffOnly, strict bool
	sync := &cobra.Command{
		Use: "sync", Short: "Discover downstream tools matched by rules and update exports.lock.yaml", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if *path == "" {
				return fmt.Errorf("set AIRLOCK_CONFIG or --config")
			}
			cfg, err := controlplane.LoadWith(*path, controlplane.LoadOptions{SkipLock: true})
			if err != nil {
				return err
			}
			if len(cfg.Rules) == 0 {
				return fmt.Errorf("exports file has no rules to sync")
			}
			next, err := app.SyncLock(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			poisoned := app.ScanLock(next)
			for _, p := range poisoned {
				fmt.Fprintf(
					cmd.ErrOrStderr(),
					"warning: %s/%s description reads like model instructions (%s); review it before locking\n",
					p.Upstream,
					p.Tool,
					strings.Join(p.Signals, ","),
				)
			}
			if strict && len(poisoned) > 0 {
				return fmt.Errorf("%d tool descriptors look poisoned; lock not written", len(poisoned))
			}
			previous, err := controlplane.ReadLock(cfg.ExportsLockFile)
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
				fmt.Fprintf(
					cmd.OutOrStdout(),
					"%d changes; review them and rerun with --write to update %s\n",
					len(changes),
					cfg.ExportsLockFile,
				)
				if diffOnly {
					return fmt.Errorf("tools lock is out of date")
				}
				return nil
			}
			if err := controlplane.WriteLock(cfg.ExportsLockFile, next); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "wrote %s\n", cfg.ExportsLockFile)
			return err
		},
	}
	sync.Flags().BoolVar(&write, "write", false, "Write the new lock file")
	sync.Flags().
		BoolVar(&diffOnly, "diff", false, "Only report changes; exit non-zero when the lock is out of date (CI)")
	sync.Flags().
		BoolVar(&strict, "strict", false, "Fail when a downstream tool description looks like prompt injection")
	root.AddCommand(sync)
	return root
}
