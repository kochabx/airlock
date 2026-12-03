package cmd

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	"airlock/internal/app"
)

// statusCommand shows a running gateway's downstream health, circuit
// breakers, drift pauses and configuration versions (admin API).
func statusCommand() *cobra.Command {
	var base, tokenEnv, caFile string
	var asJSON bool
	c := &cobra.Command{
		Use: "status", Short: "Show downstream health, circuit breakers, drift pauses and lock version of a running gateway", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := apiClient{base: base, tokenEnv: tokenEnv, caFile: caFile, role: "admin"}.call(cmd, http.MethodGet, "/admin/status", nil)
			if err != nil {
				return err
			}
			if asJSON {
				_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
				return err
			}
			var status app.Status
			if err := json.Unmarshal(raw, &status); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "config  %s (loaded %s)\npolicy  %s\n", status.ConfigVersion, status.Loaded.Local().Format(time.DateTime), status.PolicyVersion)
			if status.LockFile != "" {
				fmt.Fprintf(out, "lock    %s sha256:%.12s\n", status.LockFile, status.LockSHA256)
			}
			fmt.Fprintln(out)
			w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "SERVER\tTRANSPORT\tHEALTH\tCIRCUIT\tDRIFT\tPINS")
			for _, s := range status.Servers {
				health, drift := "ok", "-"
				if !s.Healthy {
					health = "DOWN (" + s.Error + ")"
				}
				if s.DriftPaused {
					drift = "PAUSED"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\n", s.Name, s.Transport, health, s.Circuit, drift, s.Pins)
			}
			return w.Flush()
		},
	}
	c.Flags().StringVar(&base, "url", os.Getenv("AIRLOCK_URL"), "Gateway base URL (or AIRLOCK_URL)")
	c.Flags().StringVar(&tokenEnv, "token-env", "AIRLOCK_ADMIN_TOKEN", "Environment variable holding the admin token")
	c.Flags().StringVar(&caFile, "ca-file", "", "CA bundle for the gateway's TLS certificate")
	c.Flags().BoolVar(&asJSON, "json", false, "Print the raw JSON response")
	return c
}
