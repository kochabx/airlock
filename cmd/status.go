package cmd

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"os"
	"text/tabwriter"
	"time"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/spf13/cobra"
)

// statusCommand shows a running gateway's downstream health, circuit
// breakers, drift pauses and configuration versions (admin API).
func statusCommand() *cobra.Command {
	var base, tokenEnv, caFile string
	var asJSON bool
	var tail int
	c := &cobra.Command{
		Use: "status", Short: "Show downstream health, circuit breakers, drift pauses and lock version of a running gateway", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := apiClient{
				base:     base,
				tokenEnv: tokenEnv,
				caFile:   caFile,
				role:     iam.RoleAdmin,
			}.call(
				cmd,
				http.MethodGet,
				"/admin/status",
				nil,
			)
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
			fmt.Fprintf(
				out,
				"config  %s (loaded %s)\npolicy  %s\n",
				status.ConfigVersion,
				status.Loaded.Local().Format(time.DateTime),
				status.PolicyVersion,
			)
			if r := status.ToolReviews; r != nil {
				fmt.Fprintf(out, "tools   %d approved, %d pending review\n", r[string(controlplane.ReviewApproved)], r[string(controlplane.ReviewPending)])
			}
			fmt.Fprintln(out)
			w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "UPSTREAM\tTRANSPORT\tHEALTH\tCIRCUIT\tDRIFT\tPINS")
			for _, s := range status.Upstreams {
				health, drift := "ok", "-"
				if !s.Healthy {
					health = "DOWN (" + s.Error + ")"
				}
				if s.DriftPaused {
					drift = "PAUSED"
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\n", s.Name, s.Transport, health, s.Circuit, drift, s.Pins)
			}
			if err := w.Flush(); err != nil {
				return err
			}
			for _, s := range status.Upstreams {
				if tail <= 0 || s.Stderr == nil || len(s.Stderr.Lines) == 0 && s.Stderr.Dropped == 0 {
					continue
				}
				lines := s.Stderr.Lines[max(0, len(s.Stderr.Lines)-tail):]
				fmt.Fprintf(
					out,
					"\nstderr %s (last %d of %d kept lines, %d dropped, %d truncated)\n",
					s.Name,
					len(lines),
					len(s.Stderr.Lines),
					s.Stderr.Dropped,
					s.Stderr.Truncated,
				)
				for _, l := range lines {
					fmt.Fprintf(out, "  %s  %s\n", l.Time.Local().Format(time.TimeOnly), l.Line)
				}
			}
			return nil
		},
	}
	c.Flags().
		StringVar(&base, "url", os.Getenv("AIRLOCK_URL"), "Gateway management base URL: the adminListen address when set (or AIRLOCK_URL)")
	c.Flags().StringVar(&tokenEnv, "token-env", "AIRLOCK_ADMIN_TOKEN", "Environment variable holding the admin token")
	c.Flags().StringVar(&caFile, "ca-file", "", "CA bundle for the gateway's TLS certificate")
	c.Flags().BoolVar(&asJSON, "json", false, "Print the raw JSON response")
	c.Flags().IntVar(&tail, "stderr-lines", 10, "Scrubbed stderr lines to show per stdio upstream (0 hides them)")
	return c
}
