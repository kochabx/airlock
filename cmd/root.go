// Package cmd defines the airlock command line: Cobra commands, flag
// binding and exit handling. The gateway itself lives in internal/app.
package cmd

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"

	"github.com/spf13/cobra"
)

// NewRoot constructs the CLI. Running without a subcommand starts the
// gateway, like `airlock serve`.
func NewRoot(logger *slog.Logger) *cobra.Command {
	var path string
	var opts app.ServeOptions
	runGateway := func(command *cobra.Command, _ []string) error {
		return app.Serve(command.Context(), path, logger, opts)
	}
	root := &cobra.Command{
		Use:   "airlock",
		Short: "Zero-trust MCP gateway: policy, approval and audit for every agent tool call",
		Long: `airlock sits between AI agents and MCP servers. Every tool call is
authenticated, checked against OPA policy, held for human approval when it
writes, redacted on the way out and recorded in a tamper-evident audit log.

Run without a command to start the gateway (same as "airlock serve").`,
		Args: cobra.NoArgs, SilenceUsage: true, SilenceErrors: true, RunE: runGateway,
	}
	root.PersistentFlags().
		StringVarP(&path, "config", "c", os.Getenv("AIRLOCK_CONFIG"), "airlock YAML configuration (airlock.yaml)")
	var logFormat string
	root.PersistentFlags().
		StringVar(&logFormat, "log-format", "", "Log format on stderr: auto (colored text on a terminal, JSON otherwise), text or json; default $AIRLOCK_LOG_FORMAT or auto")
	root.PersistentPreRunE = func(*cobra.Command, []string) error { return configureLogger(logger, logFormat) }
	root.CompletionOptions.DisableDefaultCmd = true
	cobra.EnableCommandSorting = false // list commands in the order they are added
	serve := &cobra.Command{Use: "serve", Short: "Start the MCP gateway", Args: cobra.NoArgs, RunE: runGateway}
	serve.Flags().
		BoolVar(&opts.UI, "ui", false, "Mount the embedded management console at /ui (HTTP mode; off by default)")
	root.AddCommand(
		serve,
		devCommand(logger),
		initCommand(),
		checkCommand(&path),
		statusCommand(),
		exportsCommand(
			&path,
			logger,
		),
		policyCommand(&path, logger),
		approvalCommand(),
		auditCommand(),
		accountCommand(&path),
		pluginCommand(&path, logger),
	)
	root.AddCommand(sandboxCommand())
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
