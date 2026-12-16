// Package cmd defines the airlock command line: Cobra commands, flag
// binding and exit handling. The gateway itself lives in internal/app.
package cmd

import (
	"fmt"
	"log/slog"
	"os"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/controlplane"

	"github.com/spf13/cobra"
)

const defaultConfigPath = "/etc/airlock/airlock.yaml"

// NewRoot constructs the CLI. Running without a subcommand starts the
// gateway, like `airlock serve`.
func NewRoot(logger *slog.Logger) *cobra.Command {
	var path string
	var opts app.ServeOptions
	runGateway := func(command *cobra.Command, _ []string) error {
		return app.Serve(command.Context(), resolveConfigPath(path), logger, opts)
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
	serve.Flags().
		StringVar(&opts.SeedFile, "seed-file", os.Getenv("AIRLOCK_SEED_FILE"), "One-time YAML/JSON seed file imported on first empty-database startup")
	root.AddCommand(
		serve,
		runnerCommand(logger),
		stdioBridgeCommand(logger),
		initCommand(),
		checkCommand(&path),
		statusCommand(),
		configCommand(&path),
		exportsCommand(
			&path,
			logger,
		),
		policyCommand(&path, logger),
		approvalCommand(),
		auditCommand(),
		accountCommand(&path),
		iamCommand(&path),
		pluginCommand(&path, logger),
	)
	return root
}

func resolveConfigPath(path string) string {
	if path != "" {
		return path
	}
	if _, err := os.Stat(defaultConfigPath); err == nil {
		return defaultConfigPath
	}
	return ""
}

func loadConfig(path *string) (controlplane.Config, error) {
	p := resolveConfigPath(*path)
	if p == "" {
		return controlplane.Config{}, fmt.Errorf("set AIRLOCK_CONFIG or --config")
	}
	return controlplane.Load(p)
}
