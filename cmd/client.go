package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

const (
	// apiTimeout bounds one call to the gateway's management API;
	// maxAPIResponse caps its reply (an audit search can be large).
	apiTimeout     = 30 * time.Second
	maxAPIResponse = 8 << 20
	// serverGrace is the read-header timeout and shutdown grace of the
	// small servers the CLI runs (`policy serve`).
	serverGrace   = 5 * time.Second
	envAdminToken = "AIRLOCK_ADMIN_TOKEN"
)

// apiClient calls the gateway's HTTP API. The token comes from an
// environment variable, never a flag, so it does not land in shell history
// or the process list.
type apiClient struct {
	base, tokenEnv, caFile string
	role                   string // reviewer | admin, for error messages
}

func (a *apiClient) bindFlags(flags *pflag.FlagSet, defaultTokenEnv string) {
	flags.StringVar(&a.base, "url", os.Getenv("AIRLOCK_URL"),
		"Gateway management base URL: the adminListen address when set (or AIRLOCK_URL)")
	flags.StringVar(&a.tokenEnv, "token-env", defaultTokenEnv, "Environment variable holding the "+a.role+" token")
	flags.StringVar(&a.caFile, "ca-file", "", "CA bundle for the gateway's TLS certificate")
}

func (a *apiClient) call(cmd *cobra.Command, method, path string, body any) ([]byte, error) {
	return a.callContext(cmd.Context(), method, path, body)
}

func (a apiClient) callContext(ctx context.Context, method, path string, body any) ([]byte, error) {
	if a.base == "" {
		return nil, errors.New("set --url or AIRLOCK_URL")
	}
	token := os.Getenv(a.tokenEnv)
	if token == "" {
		return nil, fmt.Errorf("%s token missing: set %s", a.role, a.tokenEnv)
	}
	client := &http.Client{Timeout: apiTimeout}
	if a.caFile != "" {
		pem, err := os.ReadFile(a.caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid CA file")
		}
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(a.base, "/")+path, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set(protocol.HeaderAuthorization, protocol.BearerPrefix+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// Read one byte past the cap so an oversized reply is refused instead of
	// being returned silently truncated.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponse+1))
	if err != nil {
		return nil, err
	}
	oversized := len(raw) > maxAPIResponse
	raw = raw[:min(len(raw), maxAPIResponse)]
	if resp.StatusCode >= 300 {
		var problem struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &problem) == nil && problem.Error != "" {
			return nil, fmt.Errorf("%s: %s (HTTP %d)", problem.Error, problem.Message, resp.StatusCode)
		}
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if oversized {
		return nil, fmt.Errorf("gateway response exceeds %d bytes", maxAPIResponse)
	}
	return raw, nil
}
