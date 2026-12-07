package cmd

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/controlplane"

	"github.com/spf13/cobra"
)

// devCommand starts a local development gateway in front of the given MCP
// servers, with the console, a SQLite database and an agent token.
func devCommand(logger *slog.Logger) *cobra.Command {
	var (
		httpUpstreams  []string
		stdioUpstreams []string
		opts           app.DevOptions
	)
	command := &cobra.Command{
		Use:   "dev",
		Short: "Run a local development gateway in front of MCP servers",
		Long: `dev writes a development configuration for the given MCP servers, creates
an agent account with an API token, prints the client configuration and
starts the gateway with the console.

Tools that declare readOnlyHint are exposed as read tools; everything else
needs an approved plan, which you approve in the console. Rerun without
--upstream/--stdio to reuse the configuration in --dir.`,
		Example: `  airlock dev --upstream k8s=http://127.0.0.1:8090/mcp
  airlock dev --stdio "fs=npx -y @modelcontextprotocol/server-filesystem ." --auto-approve-read`,
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			upstreams, err := devUpstreams(httpUpstreams, stdioUpstreams)
			if err != nil {
				return err
			}
			opts.Upstreams = upstreams
			session, err := app.PrepareDev(command.Context(), opts, logger)
			if err != nil {
				return err
			}
			printDevSession(command.OutOrStdout(), session)
			return app.Serve(command.Context(), session.ConfigPath, logger, app.ServeOptions{UI: true})
		},
	}
	state, err := os.UserConfigDir()
	if err != nil {
		state = "."
	}
	flags := command.Flags()
	flags.StringArrayVar(&httpUpstreams, "upstream", nil, "Streamable HTTP MCP server as name=url (repeatable)")
	flags.StringArrayVar(&stdioUpstreams, "stdio", nil, `stdio MCP server as "name=command args" (repeatable)`)
	flags.StringVar(&opts.Dir, "dir", filepath.Join(state, "airlock", "dev"), "Directory for the configuration, keys, database and audit log")
	flags.StringVar(&opts.Listen, "listen", "127.0.0.1:8080", "Loopback address to listen on")
	flags.BoolVar(&opts.AutoApproveRead, "auto-approve-read", false, "Expose read-only tools without reviewing their descriptors first")
	return command
}

func devUpstreams(httpSpecs, stdioSpecs []string) (map[string]controlplane.Upstream, error) {
	out := map[string]controlplane.Upstream{}
	add := func(spec string, build func(string) (controlplane.Upstream, error)) error {
		name, value, ok := strings.Cut(spec, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" || value == "" || strings.ContainsAny(name, ". \t") {
			return fmt.Errorf("%q: expected name=value with a name without dots or spaces", spec)
		}
		if _, dup := out[name]; dup {
			return fmt.Errorf("upstream %q given twice", name)
		}
		u, err := build(value)
		out[name] = u
		return err
	}
	for _, spec := range httpSpecs {
		if err := add(spec, func(url string) (controlplane.Upstream, error) {
			return controlplane.Upstream{Transport: "http", Endpoint: url}, nil
		}); err != nil {
			return nil, err
		}
	}
	for _, spec := range stdioSpecs {
		if err := add(spec, func(line string) (controlplane.Upstream, error) {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				return controlplane.Upstream{}, errors.New("--stdio needs a command")
			}
			// Resolve now: a typo fails here with a clear message instead of
			// as an upstream that never starts.
			command, err := exec.LookPath(fields[0])
			if err != nil {
				return controlplane.Upstream{}, fmt.Errorf("--stdio %q: %w", fields[0], err)
			}
			return controlplane.Upstream{Transport: "stdio", Command: command, Args: fields[1:]}, nil
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func printDevSession(w io.Writer, s app.DevSession) {
	header := "Bearer " + s.Token
	fmt.Fprintf(w, "\nairlock dev — configuration %s\n\n", s.ConfigPath)
	fmt.Fprintf(w, "  MCP endpoint  %s (agent %s)\n", s.Endpoint, s.Agent)
	fmt.Fprintf(w, "  Console       %s (first run: enter the setup token from the log below)\n\n", s.ConsoleURL)
	for _, name := range slices.Sorted(maps.Keys(s.ReadOnly)) {
		fmt.Fprintf(w, "  %s: %d read-only tools; others need approval\n", name, len(s.ReadOnly[name]))
	}
	for _, name := range slices.Sorted(maps.Keys(s.Unreachable)) {
		fmt.Fprintf(w, "  %s: unreachable (%s); every tool needs approval\n", name, s.Unreachable[name])
	}
	fmt.Fprintf(w, "\nClaude Code:\n  claude mcp add --transport http airlock %s --header %q\n", s.Endpoint, "Authorization: "+header)
	cursor, _ := json.Marshal(map[string]any{
		"mcpServers": map[string]any{"airlock": map[string]any{"url": s.Endpoint, "headers": map[string]string{"Authorization": header}}},
	}, json.Deterministic(true), jsontext.WithIndentPrefix("  "), jsontext.WithIndent("  "))
	fmt.Fprintf(w, "\nCursor (.cursor/mcp.json):\n  %s\n\n", cursor)
}
