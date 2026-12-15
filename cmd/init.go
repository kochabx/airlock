package cmd

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/broker"

	"github.com/spf13/cobra"
)

// initCommand writes a starting configuration for the standalone or ha
// deployment profile.
func initCommand() *cobra.Command {
	var (
		opts  app.InitOptions
		specs []string
	)
	command := &cobra.Command{
		Use:   "init",
		Short: "Write a starting configuration (standalone or ha profile)",
		Long: `init writes airlock.yaml, upstreams.yaml, exports.yaml and .env.example
into --dir. The ha profile adds a development CA and client certificate in
certs/ for mTLS towards the MCP servers.

Each reachable upstream gets a read rule for the tools it declares
read-only; unreachable ones get a placeholder to edit. Validate the result
with "airlock check -c <dir>/airlock.yaml".`,
		Example: `  airlock init --profile standalone --upstream k8s=https://k8s-mcp.internal/mcp
  airlock init --profile ha --dir deploy/airlock --offline`,
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			opts.Upstreams = map[string]string{}
			for _, spec := range specs {
				name, endpoint, ok := strings.Cut(spec, "=")
				if !ok || name == "" || endpoint == "" || strings.ContainsAny(name, ". \t") {
					return fmt.Errorf("--upstream %q: expected name=https://host/mcp", spec)
				}
				if _, dup := opts.Upstreams[name]; dup {
					return fmt.Errorf("upstream %q given twice", name)
				}
				opts.Upstreams[name] = endpoint
			}
			res, err := app.Init(command.Context(), opts)
			if err != nil {
				return err
			}
			w := command.OutOrStdout()
			for _, f := range res.Files {
				fmt.Fprintln(w, "wrote", f)
			}
			for _, name := range slices.Sorted(maps.Keys(res.ReadOnly)) {
				fmt.Fprintf(w, "%s: %d read-only tools in %s-read\n", name, len(res.ReadOnly[name]), name)
			}
			for _, name := range slices.Sorted(maps.Keys(res.Unreachable)) {
				fmt.Fprintf(w, "%s: unreachable (%s); edit the placeholder in exports.yaml\n", name, res.Unreachable[name])
			}
			fmt.Fprintln(w, "\nNext: copy .env.example to .env, fill it in, then run airlock check.")
			return nil
		},
	}
	flags := command.Flags()
	flags.StringVar(&opts.Dir, "dir", ".", "Directory to write into")
	flags.StringVar(&opts.Profile, "profile", app.ProfileStandalone, "Deployment profile: standalone (one replica, SQLite) or ha (PostgreSQL, Redis, mTLS)")
	flags.StringVar(&opts.Environment, "environment", broker.EnvProduction, "Environment name policy sees")
	flags.StringArrayVar(&specs, "upstream", nil, "Streamable HTTP MCP server as name=url (repeatable)")
	flags.BoolVar(&opts.Offline, "offline", false, "Do not connect to upstreams to find their read-only tools")
	flags.BoolVar(&opts.Force, "force", false, "Overwrite existing files")
	return command
}
