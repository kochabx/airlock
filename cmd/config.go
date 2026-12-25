package cmd

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/app/preflight"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/spf13/cobra"
)

func configCommand(cfgPath *string) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Validate configuration and import or export declarative bundles",
	}
	var importFile string
	imp := &cobra.Command{
		Use:   "import",
		Short: "Import a YAML/JSON seed bundle into the control-plane database",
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
			n, err := app.SeedConfig(c.Context(), cfg, raw, "cli")
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(c.OutOrStdout(), "imported %d item(s)\n", n)
			return nil
		},
	}
	imp.Flags().StringVarP(&importFile, "file", "f", "", "YAML or JSON seed bundle path")
	_ = imp.MarkFlagRequired("file")

	cmd.AddCommand(imp, configCheckCommand(cfgPath))
	return cmd
}

func configCheckCommand(cfgPath *string) *cobra.Command {
	var against, gateway, output, ca string
	command := &cobra.Command{
		Use:   "check",
		Short: "Validate local configuration and classify changes against a baseline",
		Args:  cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) (commandErr error) {
			var emitted bool
			defer func() {
				if commandErr != nil && output == "json" && !emitted {
					raw, _ := json.Marshal(map[string]any{"valid": false, "error": commandErr.Error()})
					_, _ = fmt.Fprintln(c.OutOrStdout(), string(raw))
				}
			}()
			if output != "text" && output != "json" {
				return fmt.Errorf("--output must be text or json")
			}
			cfg, err := loadConfig(cfgPath)
			if err != nil {
				return err
			}
			if err := preflight.CheckLocalConfig(c.Context(), cfg); err != nil {
				return err
			}
			var changes []controlplane.Change
			var unverified []string
			var effectiveSources map[string]string
			switch {
			case against != "":
				base, err := controlplane.Load(against)
				if err != nil {
					return err
				}
				changes = controlplane.Diff(base, cfg)
			case gateway != "":
				client := apiClient{base: gateway, caFile: ca, tokenEnv: envAdminToken, role: iam.RoleAdmin}
				raw, err := client.call(c, http.MethodGet, "/admin/config/effective", nil)
				if err != nil {
					return err
				}
				var effective controlplane.EffectiveConfig
				if err := json.Unmarshal(raw, &effective); err != nil {
					return err
				}
				effectiveSources = effective.Sources
				changes, unverified, err = effective.CompareEffective(cfg)
				if err != nil {
					return err
				}
				slices.Sort(unverified)
			}

			report := struct {
				Valid             bool             `json:"valid"`
				Changes           []reportedChange `json:"changes"`
				RestartRequired   bool             `json:"restartRequired"`
				UnverifiedSecrets []string         `json:"unverifiedSecrets,omitempty"`
			}{Valid: true, Changes: make([]reportedChange, 0, len(changes)), UnverifiedSecrets: unverified}
			reloadErr := controlplane.CheckChanges(changes, nil)
			report.RestartRequired = reloadErr != nil
			for _, change := range changes {
				entry := reportedChange{FieldMeta: change.FieldMeta, Direction: change.Direction(),
					CurrentSource: effectiveSources[change.Path]}
				if change.Secret {
					entry.Changed = true
				} else {
					entry.Old, entry.New = &change.Old, &change.New
				}
				report.Changes = append(report.Changes, entry)
			}
			w := c.OutOrStdout()
			if output == "json" {
				raw, err := json.Marshal(report, json.Deterministic(true))
				if err != nil {
					return err
				}
				emitted = true
				if _, err := fmt.Fprintln(w, string(raw)); err != nil {
					return err
				}
			} else if err := writeConfigChanges(w, report.Changes, unverified); err != nil {
				return err
			}
			return reloadErr
		},
	}
	command.Flags().StringVar(&against, "against", "", "Compare against a baseline YAML file")
	command.Flags().StringVar(&gateway, "against-gateway", "", "Compare against a dedicated management listener")
	command.Flags().StringVar(&ca, "ca-file", "", "CA bundle for the management listener")
	command.Flags().StringVarP(&output, "output", "o", "text", "Output format (text or json)")
	command.MarkFlagsMutuallyExclusive("against", "against-gateway")
	return command
}

type reportedChange struct {
	controlplane.FieldMeta
	Old           *any   `json:"old,omitzero"`
	New           *any   `json:"new,omitzero"`
	Changed       bool   `json:"changed,omitempty"`
	Direction     string `json:"direction,omitempty"`
	CurrentSource string `json:"currentSource,omitempty"`
}

func writeConfigChanges(w io.Writer, changes []reportedChange, unverified []string) error {
	if len(changes) == 0 {
		if _, err := fmt.Fprintln(w, "Configuration valid. No changes detected."); err != nil {
			return err
		}
	}
	for _, change := range changes {
		source := "file only"
		if change.DB {
			source = "file or DB"
		}
		if change.CurrentSource != "" {
			source += ", current " + change.CurrentSource
		}
		if change.Security {
			source += ", security " + change.Direction
		}
		values := "changed"
		if !change.Changed {
			old, err := json.Marshal(change.Old, json.Deterministic(true))
			if err != nil {
				return err
			}
			next, err := json.Marshal(change.New, json.Deterministic(true))
			if err != nil {
				return err
			}
			values = string(old) + " → " + string(next)
		}
		mode := "restart"
		if change.Hot {
			mode = "hot"
		}
		if _, err := fmt.Fprintf(w, "%s (%s, %s) %s\n", change.Path, mode, source, values); err != nil {
			return err
		}
	}
	for _, path := range unverified {
		if _, err := fmt.Fprintln(w, path, "(credential reference redacted by gateway)"); err != nil {
			return err
		}
	}
	return nil
}

// ExitCode maps a valid configuration that requires a rolling restart to 2.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	if _, ok := errors.AsType[*controlplane.ReloadError](err); ok {
		return 2
	}
	return 1
}
