package cmd

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/kochabx/airlock/internal/app"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/spf13/cobra"
)

func toolsCommand(path *string, _ *slog.Logger) *cobra.Command {
	root := &cobra.Command{
		Use:   "tools",
		Short: "Inspect, approve, disable, and snapshot tools in the catalog",
	}
	root.AddCommand(
		toolsListCommand(path),
		toolsShowCommand(path),
		toolsApproveCommand(path),
		toolsDisableCommand(path),
		toolsRejectCommand(path),
		toolsSnapshotCommand(path),
	)
	return root
}

func parseToolRef(ref string) (upstream, downstream string, err error) {
	upstream, downstream, ok := strings.Cut(ref, "/")
	if !ok || upstream == "" || downstream == "" {
		return "", "", fmt.Errorf("invalid tool reference %q: expected <upstream>/<downstream>", ref)
	}
	return upstream, downstream, nil
}

func toolsListCommand(path *string) *cobra.Command {
	var upstream, state string
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List tools in the catalog",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			store, closeStore, err := app.OpenCapabilities(c.Context(), cfg)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			items, err := store.ListTools(c.Context(), upstream, brokercp.ToolState(state))
			if err != nil {
				return err
			}
			if asJSON {
				raw, err := json.Marshal(items)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(c.OutOrStdout(), string(raw))
				return err
			}
			tw := tabwriter.NewWriter(c.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "TOOL\tEXPOSED\tSTATE\tACCESS\tVERSION")
			for _, t := range items {
				_, _ = fmt.Fprintf(tw, "%s/%s\t%s\t%s\t%s\t%d\n", t.Upstream, t.Downstream, t.ExposedName, t.State, t.Spec.Access, t.Version)
			}
			return tw.Flush()
		},
	}
	cmd.Flags().StringVar(&upstream, "upstream", "", "Filter by upstream name")
	cmd.Flags().StringVar(&state, "state", "", "Filter by state (discovered, active, disabled, rejected, drifted)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output JSON")
	return cmd
}

func toolsShowCommand(path *string) *cobra.Command {
	return &cobra.Command{
		Use:   "show <upstream>/<downstream>",
		Short: "Show full tool contract and governance spec",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			upstream, downstream, err := parseToolRef(args[0])
			if err != nil {
				return err
			}
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			store, closeStore, err := app.OpenCapabilities(c.Context(), cfg)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			rec, err := store.GetTool(c.Context(), upstream, downstream)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(c.OutOrStdout(), string(raw))
			return err
		},
	}
}

func toolsApproveCommand(path *string) *cobra.Command {
	var sha string
	cmd := &cobra.Command{
		Use:   "approve <upstream>/<downstream>",
		Short: "Approve a discovered or drifted tool descriptor directly in the database",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			upstream, downstream, err := parseToolRef(args[0])
			if err != nil {
				return err
			}
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			store, closeStore, err := app.OpenCapabilities(c.Context(), cfg)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			actor := os.Getenv("USER")
			if actor == "" {
				actor = "cli"
			}
			rec, err := store.ApproveTool(c.Context(), upstream, downstream, sha, nil, "cli:"+actor, 0)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(c.OutOrStdout(), "approved %s/%s (sha256=%s, version=%d)\n", rec.Upstream, rec.Downstream, rec.ApprovedSHA256, rec.Version)
			return err
		},
	}
	cmd.Flags().StringVar(&sha, "sha256", "", "Expected pending descriptor SHA-256")
	return cmd
}

func toolsDisableCommand(path *string) *cobra.Command {
	return toolStateCommand(path, "disable", "Disable a tool", brokercp.ToolDisabled)
}

func toolsRejectCommand(path *string) *cobra.Command {
	return toolStateCommand(path, "reject", "Reject a pending tool descriptor", brokercp.ToolRejected)
}

func toolStateCommand(path *string, use, short string, state brokercp.ToolState) *cobra.Command {
	return &cobra.Command{
		Use:   use + " <upstream>/<downstream>",
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			upstream, downstream, err := parseToolRef(args[0])
			if err != nil {
				return err
			}
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			store, closeStore, err := app.OpenCapabilities(c.Context(), cfg)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			actor := os.Getenv("USER")
			if actor == "" {
				actor = "cli"
			}
			rec, err := store.SetToolState(c.Context(), upstream, downstream, state, "cli:"+actor, 0)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(c.OutOrStdout(), "%s %s/%s (version=%d)\n", rec.State, rec.Upstream, rec.Downstream, rec.Version)
			return err
		},
	}
}

func toolsSnapshotCommand(path *string) *cobra.Command {
	snap := &cobra.Command{
		Use:   "snapshot",
		Short: "Export or import catalog snapshots",
	}
	var outFile string
	exp := &cobra.Command{
		Use:   "export",
		Short: "Export active tools, variants, resources, and prompts to JSON",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			store, closeStore, err := app.OpenCapabilities(c.Context(), cfg)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			s, err := app.ExportSnapshot(c.Context(), store)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(s)
			if err != nil {
				return err
			}
			if outFile == "" || outFile == "-" {
				_, err = fmt.Fprintln(c.OutOrStdout(), string(raw))
				return err
			}
			return os.WriteFile(outFile, raw, 0o600)
		},
	}
	exp.Flags().StringVarP(&outFile, "output", "o", "", "Output JSON file path (default stdout)")

	var approve bool
	imp := &cobra.Command{
		Use:   "import <file>",
		Short: "Import a catalog snapshot JSON file",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if args[0] == "" {
				return errors.New("snapshot file path is required")
			}
			//nolint:gosec // G304: operator-specified snapshot file
			raw, err := os.ReadFile(args[0])
			if err != nil {
				return err
			}
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			store, closeStore, err := app.OpenCapabilities(c.Context(), cfg)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			actor := os.Getenv("USER")
			if actor == "" {
				actor = "cli"
			}
			n, err := app.ImportSnapshot(c.Context(), store, raw, approve, "cli:"+actor)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(c.OutOrStdout(), "imported %d catalog item(s) (approve=%v)\n", n, approve)
			return err
		},
	}
	imp.Flags().BoolVar(&approve, "approve", false, "Activate imported tools immediately")
	snap.AddCommand(exp, imp)
	return snap
}
