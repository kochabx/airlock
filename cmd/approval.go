package cmd

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
)

// approvalCommand drives the Headless review API from a terminal. The
// reviewer token comes from an environment variable, never a flag, so it
// does not land in shell history or the process list.
func approvalCommand() *cobra.Command {
	var base, tokenEnv, caFile string
	root := &cobra.Command{Use: "approval", Short: "Review plans through the gateway's Headless API"}
	root.PersistentFlags().
		StringVar(&base, "url", os.Getenv("AIRLOCK_URL"), "Gateway management base URL: the adminListen address when set (or AIRLOCK_URL)")
	root.PersistentFlags().
		StringVar(&tokenEnv, "token-env", "AIRLOCK_REVIEWER_TOKEN", "Environment variable holding the reviewer token")
	root.PersistentFlags().StringVar(&caFile, "ca-file", "", "CA bundle for the gateway's TLS certificate")

	call := func(cmd *cobra.Command, method, path string, body any) ([]byte, error) {
		return apiClient{base: base, tokenEnv: tokenEnv, caFile: caFile, role: "reviewer"}.call(cmd, method, path, body)
	}

	var state, owner, tool string
	var limit int
	var asJSON bool
	list := &cobra.Command{
		Use: "list", Short: "List plans (default: waiting for approval)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			q := url.Values{}
			for key, value := range map[string]string{"state": state, "owner": owner, "tool": tool} {
				if value != "" {
					q.Set(key, value)
				}
			}
			if limit > 0 {
				q.Set("limit", fmt.Sprint(limit))
			}
			raw, err := call(cmd, http.MethodGet, "/approvals?"+q.Encode(), nil)
			if err != nil {
				return err
			}
			if asJSON {
				_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
				return err
			}
			var body struct {
				Plans []broker.PlanView `json:"plans"`
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tSTATE\tTOOL\tOWNER\tAPPROVALS\tEXPIRES\tIMPACT")
			for _, p := range body.Plans {
				fmt.Fprintf(
					w,
					"%s\t%s\t%s\t%s\t%d/%d\t%s\t%s\n",
					p.ID,
					p.State,
					p.Tool,
					p.Owner,
					len(p.Approvals),
					max(1, p.Quorum),
					p.Expires.Local().Format(time.DateTime),
					p.Impact,
				)
			}
			return w.Flush()
		},
	}
	list.Flags().StringVar(&state, "state", string(plans.Planned), "Plan state (planned, approved, unknown, ...; empty for all)")
	list.Flags().StringVar(&owner, "owner", "", "Only plans requested by this subject")
	list.Flags().StringVar(&tool, "tool", "", "Only plans for this tool")
	list.Flags().IntVar(&limit, "limit", 0, "Maximum plans to list (1-200)")
	list.Flags().BoolVar(&asJSON, "json", false, "Print the raw JSON response")

	view := &cobra.Command{
		Use: "view <plan-id>", Short: "Show a plan with its impact and dry-run preview", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := call(cmd, http.MethodGet, "/approvals/"+url.PathEscape(args[0]), nil)
			if err != nil {
				return err
			}
			_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
			return err
		},
	}
	var reason, totp string
	review := func(use, short, suffix string, needsReason, takesTOTP bool) *cobra.Command {
		c := &cobra.Command{
			Use: use + " <plan-id>", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				var body any
				if needsReason && reason == "" {
					return errors.New("--reason is required")
				}
				fields := map[string]string{}
				if reason != "" {
					fields["reason"] = reason
				}
				if takesTOTP && totp != "" {
					// One-time code valid for about a minute; no lasting secret.
					fields["totp"] = totp
				}
				if len(fields) > 0 {
					body = fields
				}
				if _, err := call(cmd, http.MethodPost, "/approvals/"+url.PathEscape(args[0])+suffix, body); err != nil {
					return err
				}
				_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s: done\n", use)
				return err
			},
		}
		c.Flags().StringVar(&reason, "reason", "", "Reason recorded in the audit trail")
		if takesTOTP {
			c.Flags().StringVar(&totp, "totp", "", "Current 6-digit code from your authenticator app")
		}
		return c
	}
	var resolveState, executionID string
	resolve := &cobra.Command{
		Use: "resolve <plan-id>", Short: "Settle a plan whose execution outcome is unknown", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			body := map[string]string{"state": resolveState}
			if executionID != "" {
				body["executionId"] = executionID
			}
			if _, err := call(cmd, http.MethodPost, "/approvals/"+url.PathEscape(args[0])+"/resolve", body); err != nil {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "resolve: done")
			return err
		},
	}
	resolve.Flags().StringVar(&resolveState, "state", "", "succeeded or failed")
	resolve.Flags().StringVar(&executionID, "execution-id", "", "Downstream execution ID, if known")
	_ = resolve.MarkFlagRequired("state")

	root.AddCommand(grantCommand(call))
	root.AddCommand(list, view,
		review("approve", "Approve a plan (one vote toward its quorum)", "", false, true),
		review("reject", "Reject a plan", "/reject", false, false),
		review(iam.RoleBreakGlass, "Emergency approval without quorum (break-glass role)", "/break-glass", true, true),
		resolve)
	return root
}

// grantCommand manages JIT access windows.
func grantCommand(call func(cmd *cobra.Command, method, path string, body any) ([]byte, error)) *cobra.Command {
	grant := &cobra.Command{Use: "grant", Short: "Time-boxed write windows that waive per-call approval (JIT access)"}
	var environment, reason string
	var scopePairs, servers []string
	var ttl time.Duration
	request := &cobra.Command{
		Use: "request", Short: "Request a window for yourself (OIDC token); a reviewer must approve it", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			scopes := map[string][]string{}
			for _, pair := range scopePairs {
				key, val, ok := strings.Cut(pair, "=")
				if !ok || key == "" || val == "" {
					return fmt.Errorf("invalid --scope %q (expected key=value)", pair)
				}
				scopes[key] = append(scopes[key], val)
			}
			raw, err := call(
				cmd,
				http.MethodPost,
				"/access",
				map[string]any{"environment": environment,
					"scopes": scopes, "upstreams": servers, "ttlSeconds": int(ttl.Seconds()), "reason": reason},
			)
			if err != nil {
				return err
			}
			var body struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), body.ID)
			return err
		},
	}
	request.Flags().StringVar(&environment, "env", "", "Environment the window covers")
	request.Flags().StringSliceVar(&scopePairs, "scope", nil, "Resource scope as key=value (repeatable)")
	request.Flags().StringSliceVar(&servers, "upstream", nil, "Upstream in scope (repeatable)")
	request.Flags().DurationVar(&ttl, "ttl", time.Hour, "Window length")
	request.Flags().StringVar(&reason, "reason", "", "Incident or ticket reference")
	for _, name := range []string{"env", "reason"} {
		_ = request.MarkFlagRequired(name)
	}
	var totp string
	approve := &cobra.Command{
		Use: "approve <grant-id>", Short: "Approve a requested window (approver role)", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var body any
			if totp != "" {
				body = map[string]string{"totp": totp}
			}
			if _, err := call(cmd, http.MethodPost, "/grants/"+url.PathEscape(args[0])+"/approve", body); err != nil {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "approve: done")
			return err
		},
	}
	approve.Flags().StringVar(&totp, "totp", "", "Current 6-digit code from your authenticator app")
	revoke := &cobra.Command{
		Use: "revoke <grant-id>", Short: "End a window now", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := call(cmd, http.MethodPost, "/grants/"+url.PathEscape(args[0])+"/revoke", nil); err != nil {
				return err
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), "revoke: done")
			return err
		},
	}
	list := &cobra.Command{
		Use: "list", Short: "List windows, newest first", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := call(cmd, http.MethodGet, "/grants", nil)
			if err != nil {
				return err
			}
			var body struct {
				Grants []struct {
					ID          string              `json:"id"`
					State       string              `json:"state"`
					Subject     string              `json:"subject"`
					Environment string              `json:"environment"`
					Reason      string              `json:"reason"`
					Scopes      map[string][]string `json:"scopes"`
					Upstreams   []string            `json:"upstreams"`
					Expires     time.Time           `json:"expires"`
				} `json:"grants"`
			}
			if err := json.Unmarshal(raw, &body); err != nil {
				return err
			}
			w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tSTATE\tSUBJECT\tENV\tSCOPE\tEXPIRES\tREASON")
			for _, g := range body.Grants {
				var scopeItems []string
				for key, vals := range g.Scopes {
					for _, val := range vals {
						scopeItems = append(scopeItems, key+":"+val)
					}
				}
				slices.Sort(scopeItems)
				scope := strings.Join(append(scopeItems, g.Upstreams...), ",")
				fmt.Fprintf(
					w,
					"%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					g.ID,
					g.State,
					g.Subject,
					g.Environment,
					scope,
					g.Expires.Local().Format(time.DateTime),
					g.Reason,
				)
			}
			return w.Flush()
		},
	}
	grant.AddCommand(request, approve, revoke, list)
	return grant
}
