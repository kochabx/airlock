package cmd

import (
	"fmt"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/app/preflight"
	"github.com/spf13/cobra"
)

func checkCommand(path *string) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use: "check", Short: "Check configuration, credentials, policy and dependencies before going live", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			p := resolveConfigPath(*path)
			if p == "" {
				return app.ErrConfigPathRequired
			}
			report := preflight.Check(cmd.Context(), p)
			if err := report.Write(cmd.OutOrStdout(), asJSON); err != nil {
				return err
			}
			if !report.OK {
				return fmt.Errorf("check: %d checks failed", report.Failed())
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the report as JSON")
	return cmd
}
