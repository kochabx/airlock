package cmd

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/kochabx/airlock/internal/app"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/controlplane"

	"github.com/spf13/cobra"
)

func exportsCommand(path *string, logger *slog.Logger) *cobra.Command {
	root := &cobra.Command{Use: "exports", Short: "Inspect exported tools and their upstream descriptors"}
	root.AddCommand(&cobra.Command{
		Use: "pin", Short: "Print current downstream descriptor fingerprints for schemaSha256", Args: cobra.NoArgs,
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
	root.AddCommand(reviewCommands(path, logger)...)
	return root
}

type reviewOpener func(*cobra.Command) (controlplane.Config, *app.ReviewStore, func() error, error)

// reviewCommands discover downstream tools into the approval database and
// review them without the console (stdio setups, CI, break-glass).
func reviewCommands(path *string, logger *slog.Logger) []*cobra.Command {
	open := func(cmd *cobra.Command) (controlplane.Config, *app.ReviewStore, func() error, error) {
		cfg, err := loadConfig(path)
		if err != nil {
			return cfg, nil, nil, err
		}
		store, closeStore, err := app.OpenReviews(cmd.Context(), cfg)
		return cfg, store, closeStore, err
	}
	return []*cobra.Command{
		syncReviewsCommand(open, logger),
		listReviewsCommand(open),
		showReviewCommand(open),
		snapshotCommand(open),
		decideReviewCommand(open, "approve", "Expose reviewed tool descriptors", true),
		decideReviewCommand(open, "reject", "Withhold pending descriptors or withdraw approved ones", false),
	}
}

func syncReviewsCommand(open reviewOpener, logger *slog.Logger) *cobra.Command {
	var check bool
	c := &cobra.Command{
		Use:   "sync",
		Short: "Discover downstream tools matched by rules and record new or changed ones for review",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, store, closeStore, err := open(cmd)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			if len(cfg.Rules) == 0 {
				return fmt.Errorf("exports file has no rules to sync")
			}
			found, err := app.Discover(cmd.Context(), cfg, store, logger, app.MemoryApprover(&cfg))
			if err != nil {
				return err
			}
			for name, reason := range found.Failed {
				fmt.Fprintf(cmd.ErrOrStderr(), "upstream %s unreachable: %s\n", name, reason)
			}
			pending, err := store.List(cmd.Context(), brokercp.ReviewPending)
			if err != nil {
				return err
			}
			fmt.Fprintf(
				cmd.OutOrStdout(),
				"%d new, %d pending review, %d removed (no rule matches)\n",
				found.Pending,
				len(pending),
				found.Pruned,
			)
			if check && (len(pending) > 0 || len(found.Failed) > 0) {
				return fmt.Errorf("tools wait for review or upstreams are unreachable")
			}
			return nil
		},
	}
	c.Flags().BoolVar(&check, "check", false, "Exit non-zero when tools wait for review or an upstream is unreachable (CI)")
	return c
}

func listReviewsCommand(open reviewOpener) *cobra.Command {
	var all bool
	c := &cobra.Command{
		Use:   "review",
		Short: "List tool descriptors waiting for review",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, store, closeStore, err := open(cmd)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			state := brokercp.ReviewPending
			if all {
				state = ""
			}
			reviews, err := store.List(cmd.Context(), state)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			app.AnnotateRules(cfg.Rules, reviews)
			for _, r := range reviews {
				fmt.Fprintf(
					out, "%s\t%s/%s\t%.12s\t%s\t%s%s\n",
					r.ID, r.Upstream, r.Tool, r.SHA256, r.State,
					formatReviewRule(r.Rule), formatReviewSignals(r.Signals),
				)
			}
			if len(reviews) == 0 {
				fmt.Fprintln(out, "nothing to review")
			}
			return nil
		},
	}
	c.Flags().BoolVar(&all, "all", false, "List every recorded descriptor, not only pending ones")
	return c
}

func formatReviewRule(r *brokercp.ReviewRule) string {
	if r == nil {
		return "NO-RULE"
	}
	rule := fmt.Sprintf("rule#%d %s", r.Index, r.Access)
	if r.Name != "" {
		rule = fmt.Sprintf("rule#%d(%s) %s", r.Index, r.Name, r.Access)
	}
	if r.Approval {
		rule += "+approval"
	}
	return rule
}

func formatReviewSignals(signals []string) string {
	if len(signals) == 0 {
		return ""
	}
	return "\tINJECTION? " + strings.Join(signals, ",")
}

func showReviewCommand(open reviewOpener) *cobra.Command {
	return &cobra.Command{
		Use:   "show <id>",
		Short: "Print one recorded descriptor in full",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, store, closeStore, err := open(cmd)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			r, err := store.Get(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			raw, err := json.Marshal(r, jsontext.WithIndent("  "))
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), string(raw))
			return err
		},
	}
}

func decideReviewCommand(open reviewOpener, use, short string, approve bool) *cobra.Command {
	var by string
	c := &cobra.Command{
		Use:   use + " <id>...",
		Short: short,
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			_, store, closeStore, err := open(cmd)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			reviewer := by
			if reviewer == "" {
				reviewer = "cli:" + os.Getenv("USER")
			}
			for _, id := range args {
				var r brokercp.ToolReview
				if approve {
					r, err = store.Approve(cmd.Context(), id, reviewer)
				} else {
					r, err = store.Reject(cmd.Context(), id, reviewer)
				}
				if err != nil {
					return fmt.Errorf("%s: %w", id, err)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s %s/%s\n", r.State, r.Upstream, r.Tool)
			}
			return nil
		},
	}
	c.Flags().StringVar(&by, "by", "", "Reviewer recorded with the decision (default cli:$USER)")
	return c
}

// snapshotCommand moves approved descriptors between environments: export
// here, review the file, import there.
func snapshotCommand(open func(*cobra.Command) (controlplane.Config, *app.ReviewStore, func() error, error)) *cobra.Command {
	root := &cobra.Command{
		Use:   "snapshot",
		Short: "Export or import approved tool descriptors (review records, not configuration)",
	}
	var output string
	export := &cobra.Command{
		Use:   "export",
		Short: "Write every approved descriptor to a snapshot file (stdout by default)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, store, closeStore, err := open(cmd)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			snap, err := app.ExportSnapshot(cmd.Context(), store)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(snap, jsontext.WithIndent("  "), json.Deterministic(true))
			if err != nil {
				return err
			}
			raw = append(raw, '\n')
			if output == "" || output == "-" {
				_, err = cmd.OutOrStdout().Write(raw)
				return err
			}
			if err := os.WriteFile(output, raw, 0o600); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.ErrOrStderr(), "wrote %d approved descriptors to %s\n", len(snap.Reviews), output)
			return err
		},
	}
	export.Flags().StringVarP(&output, "output", "o", "", "File to write (default stdout)")

	var pending, approve bool
	var by string
	importCmd := &cobra.Command{
		Use:   "import <file>",
		Short: "Show what a snapshot would change; --pending records it for console review, --approve approves it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if pending && approve {
				return fmt.Errorf("--pending and --approve are exclusive")
			}
			raw, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			var snap app.Snapshot
			if err := json.Unmarshal(raw, &snap); err != nil {
				return fmt.Errorf("%s: %w", args[0], err)
			}
			cfg, store, closeStore, err := open(cmd)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			mode, reviewer := app.ImportPlan, by
			switch {
			case pending:
				mode = app.ImportPending
			case approve:
				mode = app.ImportApprove
			}
			if reviewer == "" {
				reviewer = "snapshot:" + os.Getenv("USER")
			}
			lines, err := app.ImportSnapshot(cmd.Context(), store, snap, cfg.Rules, mode, reviewer)
			out := cmd.OutOrStdout()
			addedPending := 0
			for _, l := range lines {
				if l.AddedPending {
					addedPending++
				}
				fmt.Fprintf(out, "%-9s %s/%s %.12s\n", l.Action, l.Upstream, l.Tool, l.SHA256)
			}
			if err != nil {
				return err
			}
			switch mode {
			case app.ImportPlan:
				fmt.Fprintln(out, "nothing changed; rerun with --pending (review in the console) or --approve")
			case app.ImportPending:
				fmt.Fprintf(out, "added to pending review: %d\n", addedPending)
			default:
				fmt.Fprintln(out, "approved; running gateways pick it up within seconds")
			}
			return nil
		},
	}
	importCmd.Flags().BoolVar(&pending, "pending", false, "Record new versions as pending for review")
	importCmd.Flags().BoolVar(&approve, "approve", false, "Approve new versions (you reviewed the snapshot)")
	importCmd.Flags().StringVar(&by, "by", "", "Reviewer recorded with --approve (default snapshot:$USER)")
	root.AddCommand(export, importCmd)
	return root
}
