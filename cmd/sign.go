package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/app/cliops"
	"github.com/spf13/cobra"
)

func signCommand(path *string) *cobra.Command {
	var id, keyFile string
	var yes bool
	cmd := &cobra.Command{
		Use:   "sign",
		Short: "Inspect and sign a pending high-risk change from the database",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(id) == "" {
				return errors.New("--id is required")
			}
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			intent, err := cliops.LoadChangeIntent(cmd.Context(), cfg, id)
			if err != nil {
				return err
			}
			errOut := cmd.ErrOrStderr()
			_, _ = fmt.Fprintf(errOut, "Domain:       %s\nChange ID:    %s\nAction:       %s\nTarget:       %s\nActor:        %s\nSummary:      %s\nPayload SHA:  %s\nExpires At:   %s\n",
				intent.Domain, intent.ID, intent.Action, intent.Target, intent.Actor, intent.Summary, intent.PayloadHash,
				intent.ExpiresAt.UTC().Format(time.RFC3339))
			if !yes {
				_, _ = fmt.Fprint(errOut, "Sign this change? [y/N]: ")
				line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				ans := strings.ToLower(strings.TrimSpace(line))
				if ans != "y" && ans != "yes" {
					return errors.New("aborted")
				}
			}
			_, token, err := cliops.SignChange(cmd.Context(), cfg, id, keyFile)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), token)
			return err
		},
	}
	cmd.Flags().StringVar(&id, "id", "", "Pending change ID (chg_...)")
	cmd.Flags().StringVar(&keyFile, "key-file", "", "Ed25519 private key file (PEM or base64; required when signPublicKey is set)")
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "Confirm without interactive prompt")
	cmd.AddCommand(signKeygenCommand())
	return cmd
}

func signKeygenCommand() *cobra.Command {
	var outFile string
	cmd := &cobra.Command{
		Use:   "keygen",
		Short: "Generate an Ed25519 keypair for out-of-band change signing",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pub, privPEM, err := cliops.GenerateSignKeypair()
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
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "signPublicKey: %s\n", pub)
			return err
		},
	}
	cmd.Flags().StringVar(&outFile, "out", "", "Write the PKCS8 PEM private key to this file (mode 0600)")
	return cmd
}
