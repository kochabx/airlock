// Package cmd defines the airlock command line: Cobra commands, flag
// binding and exit handling. The gateway itself lives in internal/app.
package cmd

import (
	"fmt"
	"log/slog"
	"os"

	"airlock/internal/app"
	"airlock/internal/connector"
	"airlock/internal/controlplane"

	"github.com/spf13/cobra"
)

// NewRoot constructs the CLI. Running without a subcommand starts the
// gateway, like `airlock serve`.
func NewRoot(logger *slog.Logger) *cobra.Command {
	var path string
	runGateway := func(command *cobra.Command, _ []string) error {
		return app.Serve(command.Context(), path, logger)
	}
	root := &cobra.Command{
		Use: "airlock", Short: "Route MCP tools through a policy-controlled gateway",
		Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true, RunE: runGateway,
	}
	root.PersistentFlags().StringVarP(&path, "config", "c", os.Getenv("AIRLOCK_CONFIG"), "airlock YAML configuration (airlock.yaml)")
	root.AddCommand(&cobra.Command{
		Use: "serve", Short: "Start the MCP gateway", Args: cobra.NoArgs, RunE: runGateway,
	})
	root.AddCommand(pluginCommand(&path, logger), policyCommand(&path), auditCommand(), exportsCommand(&path, logger), controlPlaneCommand(logger), sandboxCommand(), approvalCommand(), checkCommand(&path), statusCommand())
	return root
}

func loadConfig(path *string) (controlplane.Config, error) {
	if *path == "" {
		return controlplane.Config{}, fmt.Errorf("set AIRLOCK_CONFIG or --config")
	}
	return controlplane.Load(*path)
}

// sandboxCommand is the hidden helper the stdio sandbox re-executes.
func sandboxCommand() *cobra.Command {
	return &cobra.Command{
		Use: connector.SandboxHelper, Hidden: true, DisableFlagParsing: true,
		RunE: func(_ *cobra.Command, args []string) error { return connector.SandboxMain(args) },
	}
}
