package cmd

import (
	"fmt"
	"os"

	"github.com/kochabx/airlock/internal/app/cliops"
	"github.com/spf13/cobra"
)

// accountCommand recovers local console accounts straight from the approval
// database: the way back in when the only administrator lost their password
// or TOTP device. Like the setup token, it trusts whoever can read the
// gateway's configuration and database.
func accountCommand(path *string) *cobra.Command {
	root := &cobra.Command{Use: "account", Short: "Recover console accounts from the approval database (local access)"}
	actor := "cli:" + os.Getenv("USER")
	action := func(use, short, name string) *cobra.Command {
		return &cobra.Command{
			Use: use + " <username>", Short: short, Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				cfg, err := loadConfig(path)
				if err != nil {
					return err
				}
				store, closeStore, err := cliops.OpenAccounts(cmd.Context(), cfg)
				if err != nil {
					return err
				}
				defer func() { _ = closeStore() }()
				temp, err := cliops.RecoverAccount(cmd.Context(), cfg, store, name, args[0], actor)
				if err != nil {
					return err
				}
				out := cmd.OutOrStdout()
				if name == cliops.ResetPassword {
					_, err = fmt.Fprintf(out, "temporary password for %s: %s\nIt must be changed at the next sign-in; existing sessions have ended.\n", args[0], temp)
					return err
				}
				_, err = fmt.Fprintf(out, "TOTP cleared for %s: they enroll a new device at the next sign-in; existing sessions have ended.\n", args[0])
				return err
			},
		}
	}
	setupToken := &cobra.Command{
		Use:   "setup-token",
		Short: "Issue a new one-time setup token for the first administrator (replaces the pending one)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			store, closeStore, err := cliops.OpenAccounts(cmd.Context(), cfg)
			if err != nil {
				return err
			}
			defer func() { _ = closeStore() }()
			token, err := cliops.ReissueSetupToken(cmd.Context(), cfg, store, actor)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "setup token: %s\nEnter it at /ui/ within 24 hours; any earlier token no longer works.\n", token)
			return err
		},
	}
	root.AddCommand(
		setupToken,
		action("reset-password", "Give a local user a temporary password and end their sessions", cliops.ResetPassword),
		action("reset-totp", "Clear a user's TOTP so they enroll again, and end their sessions", cliops.ResetTOTP),
	)
	return root
}
