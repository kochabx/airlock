package cmd

import (
	"bufio"
	"bytes"
	"encoding/json/jsontext"
	"fmt"
	"os"
	"path/filepath"
	"text/tabwriter"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"

	"github.com/spf13/cobra"
)

func auditCommand() *cobra.Command {
	root := &cobra.Command{Use: "audit", Short: "Verify and read audit records"}
	root.AddCommand(&cobra.Command{
		Use: "verify <audit.jsonl>", Short: "Verify a hash-chained audit log", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			file, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer file.Close()
			report, err := audit.Verify(file)
			if err != nil {
				return fmt.Errorf("audit chain broken at %w (after %d valid records)", err, report.Records)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%d records verified, head %s\n", report.Records, report.LastHash)
			return err
		},
	})
	root.AddCommand(auditQueryCommand())
	var privateKeyFile string
	decrypt := &cobra.Command{
		Use:   "decrypt <forensics.jsonl> [trace-id]",
		Short: "Decrypt forensic records with the offline private key",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			//nolint:gosec // G304: CLI-supplied private key file path
			key, err := os.ReadFile(privateKeyFile)
			if err != nil {
				return err
			}
			opener, err := audit.NewForensicsOpener(string(key))
			clear(key)
			if err != nil {
				return err
			}
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer f.Close()
			// Stream the log: a forensics file can be far larger than memory.
			scanner := bufio.NewScanner(f)
			scanner.Buffer(make([]byte, 0, 64<<10), maxForensicLine)
			for n := 1; scanner.Scan(); n++ {
				line := bytes.TrimSpace(scanner.Bytes())
				if len(line) == 0 {
					continue
				}
				if len(args) == 2 {
					traceID, peekErr := audit.PeekForensicTraceID(line)
					if peekErr == nil && traceID != args[1] {
						continue
					}
				}
				trace, plain, err := opener.Open(line)
				if err != nil {
					return fmt.Errorf("line %d (record for %s): %w", n, trace, err)
				}
				if len(args) == 1 || args[1] == trace {
					fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", trace, plain)
				}
			}
			return scanner.Err()
		},
	}
	decrypt.Flags().StringVar(&privateKeyFile, "private-key", "", "Base64 forensics private key file")
	_ = decrypt.MarkFlagRequired("private-key")
	var outDir string
	keygen := &cobra.Command{
		Use: "keygen", Short: "Create a forensics key pair (ML-KEM-768 + X25519)", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			public, private, err := audit.GenerateForensicsKey()
			if err != nil {
				return err
			}
			//nolint:gosec // G306: Ed25519 public key is non-secret
			if err := os.WriteFile(filepath.Join(outDir, "forensics.pub"), []byte(public+"\n"), 0o644); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(outDir, "forensics.key"), []byte(private+"\n"), 0o600); err != nil {
				return err
			}
			_, err = fmt.Fprintf(
				cmd.OutOrStdout(),
				"wrote forensics.pub (configure audit.forensicsPublicKeyFile) and forensics.key (keep offline)\n",
			)
			return err
		},
	}
	keygen.Flags().StringVar(&outDir, "out-dir", ".", "Directory for forensics.pub and forensics.key")
	root.AddCommand(keygen)
	root.AddCommand(decrypt)
	return root
}

// auditQueryCommand filters an audit file by trace, tool, subject, outcome,
// plan and time; --trace finds every record of one call (the traceId the
// agent saw in its result envelope).
// maxForensicLine bounds one forensic record read by audit decrypt.
const maxForensicLine = 64 << 20

func auditQueryCommand() *cobra.Command {
	var q broker.AuditQuery
	var since, until string
	var asJSON bool
	c := &cobra.Command{
		Use: "query <audit.jsonl>", Short: "Find audit records by trace ID, tool, subject, outcome or time", Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var err error
			if q.Since, err = parseWhen(since); err != nil {
				return fmt.Errorf("--since: %w", err)
			}
			if q.Until, err = parseWhen(until); err != nil {
				return fmt.Errorf("--until: %w", err)
			}
			file, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer file.Close()
			out := cmd.OutOrStdout()
			w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			if !asJSON {
				fmt.Fprintln(w, "TIME\tTRACE\tSUBJECT\tTOOL\tDECISION\tREASON\tRESULT\tPLAN")
			}
			matched, err := audit.Search(file, q, func(e audit.Event, raw jsontext.Value) error {
				if asJSON {
					_, err := fmt.Fprintf(out, "%s\n", raw)
					return err
				}
				_, err := fmt.Fprintf(
					w,
					"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					e.Time.Local().Format(time.DateTime),
					e.TraceID,
					e.Principal,
					e.Tool,
					e.Decision,
					e.Reason,
					e.Result,
					e.PlanID,
				)
				return err
			})
			if err != nil {
				return err
			}
			if !asJSON {
				if err := w.Flush(); err != nil {
					return err
				}
				fmt.Fprintf(cmd.ErrOrStderr(), "%d records\n", matched)
			}
			return nil
		},
	}
	c.Flags().StringVar(&q.TraceID, "trace", "", "Trace ID (the envelope's traceId)")
	c.Flags().StringVar(&q.Tool, "tool", "", "Tool name")
	c.Flags().StringVar(&q.Subject, "subject", "", "Principal subject")
	c.Flags().StringVar(&q.Outcome, "outcome", "", "Result, e.g. success, denied, planned, loop_blocked")
	c.Flags().StringVar(&q.PlanID, "plan", "", "Plan ID")
	c.Flags().StringVar(&since, "since", "", "Start time: RFC 3339 or a duration ago such as 2h")
	c.Flags().StringVar(&until, "until", "", "End time (exclusive): RFC 3339 or a duration ago")
	c.Flags().IntVar(&q.Limit, "limit", 0, "Stop after this many records")
	c.Flags().BoolVar(&asJSON, "json", false, "Print matching events as JSONL")
	return c
}

// parseWhen accepts RFC 3339 or a duration before now ("90m").
func parseWhen(value string) (time.Time, error) {
	if value == "" {
		return time.Time{}, nil
	}
	if d, err := time.ParseDuration(value); err == nil {
		return time.Now().Add(-d), nil
	}
	return time.Parse(time.RFC3339, value)
}
