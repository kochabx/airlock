package app

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"strings"
	"testing"

	"airlock/internal/controlplane"
)

func TestSessionKey(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	for _, raw := range []string{hex.EncodeToString(key), base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key), " " + hex.EncodeToString(key) + "\n"} {
		if got, err := sessionKey(raw); err != nil || !bytes.Equal(got, key) {
			t.Errorf("%q: %v", raw, err)
		}
	}
	for _, raw := range []string{"", "short", hex.EncodeToString(key[:16]), base64.StdEncoding.EncodeToString(append(key, 1))} {
		if _, err := sessionKey(raw); err == nil {
			t.Errorf("%q accepted", raw)
		}
	}
}

func TestConsoleSSO(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	oidc := &controlplane.OIDC{Issuer: "https://idp.example", Audience: "airlock", JWKSURL: "https://idp.example/jwks"}
	if auth, err := consoleSSO(controlplane.Config{OIDC: oidc}, logger); auth != nil || err != nil {
		t.Fatalf("SSO without uiClientId: %v %v", auth, err)
	}
	if auth, err := consoleSSO(controlplane.Config{}, logger); auth != nil || err != nil {
		t.Fatalf("SSO without oidc: %v %v", auth, err)
	}

	sso := *oidc
	sso.UIClientID, sso.UIRedirectURL, sso.UIScopes = "console", "https://gw.example/ui/auth/callback", []string{"profile"}
	sso.UIClientSecret, sso.UISessionKey = controlplane.SecretFromEnv("SSO_TEST_SECRET"), controlplane.SecretFromEnv("SSO_TEST_KEY")
	t.Setenv("SSO_TEST_SECRET", "s3cret")
	t.Setenv("SSO_TEST_KEY", hex.EncodeToString(bytes.Repeat([]byte{9}, 32)))
	auth, err := consoleSSO(controlplane.Config{OIDC: &sso}, logger)
	if err != nil || auth.ClientID != "console" || auth.ClientSecret != "s3cret" || auth.RedirectURL != sso.UIRedirectURL || auth.SessionKey[0] != 9 || auth.OIDC.Audience != "airlock" {
		t.Fatalf("consoleSSO: %v %+v", err, auth)
	}

	t.Setenv("SSO_TEST_KEY", "not-a-key")
	if _, err := consoleSSO(controlplane.Config{OIDC: &sso}, logger); err == nil || !strings.Contains(err.Error(), "uiSessionKey") {
		t.Fatalf("bad key accepted: %v", err)
	}

	var logs bytes.Buffer
	random := sso
	random.UIClientSecret, random.UISessionKey = controlplane.SecretString{}, controlplane.SecretString{}
	auth, err = consoleSSO(controlplane.Config{OIDC: &random}, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil || len(auth.SessionKey) != 32 || !strings.Contains(logs.String(), "random per-process session key") {
		t.Fatalf("random key: %v %s", err, logs.String())
	}
}
