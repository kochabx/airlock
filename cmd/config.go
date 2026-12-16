package cmd

import (
	"fmt"
	"os"

	"github.com/kochabx/airlock/internal/app"
	"github.com/spf13/cobra"
)

func configCommand(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Import or export declarative DB-first configuration bundles",
	}
	var (
		importFile string
		importMode string
		exportOut  string
	)
	imp := &cobra.Command{
		Use:   "import",
		Short: "Import a YAML/JSON bundle into the control-plane database",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cfgPath)
			if err != nil {
				return err
			}
			//nolint:gosec // G304: operator-specified import file
			raw, err := os.ReadFile(importFile)
			if err != nil {
				return err
			}
			n, err := app.ImportConfigYAML(c.Context(), cfg, raw, importMode, "cli")
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(c.OutOrStdout(), "imported %d item(s) (%s)\n", n, importMode)
			return nil
		},
	}
	imp.Flags().StringVarP(&importFile, "file", "f", "", "YAML or JSON configuration bundle path")
	imp.Flags().StringVar(&importMode, "mode", "create-only", "Import mode: create-only or replace")
	_ = imp.MarkFlagRequired("file")

	exp := &cobra.Command{
		Use:   "export",
		Short: "Export dynamic upstreams and exports as YAML",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			cfg, err := loadConfig(cfgPath)
			if err != nil {
				return err
			}
			raw, err := app.ExportConfigYAML(c.Context(), cfg)
			if err != nil {
				return err
			}
			if exportOut == "" || exportOut == "-" {
				_, err = c.OutOrStdout().Write(raw)
				return err
			}
			return os.WriteFile(exportOut, raw, 0o600)
		},
	}
	exp.Flags().StringVarP(&exportOut, "output", "o", "", "Output YAML file path (default stdout)")

	cmd.AddCommand(imp, exp)
	return cmd
}
