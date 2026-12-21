package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/app"
	"github.com/spf13/cobra"
)

func iamCommand(path *string) *cobra.Command {
	root := &cobra.Command{Use: "iam", Short: "Sign out-of-band IAM changes and manage IAM signing keys"}
	root.AddCommand(iamSignCommand(path), iamKeygenCommand())
	return root
}

func iamSignCommand(path *string) *cobra.Command {
	var id, keyFile string
	var yes bool
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Inspect and sign a pending IAM change from the approval database",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(id) == "" {
				return errors.New("--id is required")
			}
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			intent, err := app.LoadIAMChange(cmd.Context(), cfg, id)
			if err != nil {
				return err
			}
			errOut := cmd.ErrOrStderr()
			_, _ = fmt.Fprintf(errOut, "Change ID:    %s\nAction:       %s\nTarget:       %s\nActor:        %s\nSummary:      %s\nPayload SHA:  %s\nExpires At:   %s\n",
				intent.ID, intent.Action, intent.Target, intent.Actor, intent.Summary, intent.PayloadHash,
				intent.ExpiresAt.UTC().Format(time.RFC3339))
			if !yes {
				_, _ = fmt.Fprint(errOut, "Sign this IAM change? [y/N]: ")
				line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				ans := strings.ToLower(strings.TrimSpace(line))
				if ans != "y" && ans != "yes" {
					return errors.New("aborted")
				}
			}
			_, token, err := app.SignIAMChange(cmd.Context(), cfg, id, keyFile)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), token)
			return err
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "Pending IAM change ID (chg_...)")
	cmd.Flags().StringVar(&keyFile, "key-file", "", "Ed25519 private key file (PEM or base64; required when iamSignPublicKey is set)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm without interactive prompt")
	return cmd
}

func iamKeygenCommand() *cobra.Command {
	var outFile string
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate an Ed25519 keypair for out-of-band IAM change signing",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pub, privPEM, err := app.GenerateIAMSignKeypair()
			if err != nil {
				return err
			}
			if outFile != "" {
				if err := os.WriteFile(outFile, privPEM, 0o600); err != nil {
					return err
				}
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Private key written to %s (mode 0600).\n", outFile)
			} else {
				_, _ = fmt.Fprint(cmd.ErrOrStderr(), string(privPEM))
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "iamSignPublicKey: %s\n", pub)
			return err
		},
	}
	cmd.Flags().StringVar(&outFile, "out", "", "Write the PKCS8 PEM private key to this file (mode 0600)")
	return cmd
}
