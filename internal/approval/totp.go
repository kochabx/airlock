package approval

import (
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"image/png"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

var (
	ErrTOTPNotEnrolled             = errors.New("TOTP is not enrolled")
	ErrTOTPReplay                  = errors.New("TOTP code already used")
	ErrTOTPVerificationUnavailable = errors.New("TOTP verification unavailable")
)

// RFC 6238 parameters every authenticator app uses by default.
const (
	totpPeriodSeconds = 30
	totpStep          = totpPeriodSeconds * time.Second
	totpDigits        = otp.DigitsSix
	// totpSkew accepts the previous and next step for clock drift.
	totpSkew = 1
)

// TOTP checks a reviewer's second factor before an approval counts. Codes
// are bound to the reviewer subject and usable once per time step.
type TOTP struct {
	// Lookup loads the enrolled key for the authenticated subject.
	Lookup func(ctx context.Context, subject string) ([]byte, error)
	Replay broker.ReplayGuard
	Now    func() time.Time

	// insecureAcceptAll is set only by InsecureAcceptAnyTOTP.
	insecureAcceptAll bool
}

// InsecureAcceptAnyTOTP returns a verifier that accepts every code. It
// exists for tests and benchmarks, which must opt out of the second factor
// explicitly now that a nil verifier fails closed. Never wire it in a
// gateway.
func InsecureAcceptAnyTOTP() *TOTP { return &TOTP{insecureAcceptAll: true} }

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func TOTPCode(key []byte, step int64) string {
	code, err := totp.GenerateCode(totpEncoding.EncodeToString(key), time.Unix(step*totpPeriodSeconds, 0))
	if err != nil {
		return ""
	}
	return code
}

// Verify checks code for subject and returns an error wrapping
// ErrTOTPInvalid unless it is valid. A nil verifier fails closed: a desk
// wired without TOTP must not approve on a missing second factor.
func (t *TOTP) Verify(ctx context.Context, subject, code string) error {
	if t == nil {
		return fmt.Errorf("%w: TOTP verifier not configured", broker.ErrTOTPInvalid)
	}
	if t.insecureAcceptAll {
		return nil
	}
	if t.Lookup == nil {
		return fmt.Errorf("%w: %w", broker.ErrTOTPInvalid, ErrTOTPVerificationUnavailable)
	}
	key, err := t.Lookup(ctx, subject)
	if errors.Is(err, iam.ErrAccountNotFound) || (err == nil && len(key) == 0) {
		return fmt.Errorf("%w: %w", broker.ErrTOTPInvalid, ErrTOTPNotEnrolled)
	}
	if err != nil {
		return fmt.Errorf("%w: %w: %w", broker.ErrTOTPInvalid, ErrTOTPVerificationUnavailable, err)
	}
	return t.VerifyKey(ctx, subject, key, code)
}

// VerifyKey checks code against key for subject, with the same clock skew
// and single use as Verify (console login and TOTP enrollment).
func (t *TOTP) VerifyKey(ctx context.Context, subject string, key []byte, code string) error {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits.Length() || strings.Trim(code, "0123456789") != "" {
		return fmt.Errorf("%w: a %d-digit TOTP code is required", broker.ErrTOTPInvalid, totpDigits.Length())
	}
	now := time.Now
	if t.Now != nil {
		now = t.Now
	}
	current := now().Unix() / totpPeriodSeconds
	secret := totpEncoding.EncodeToString(key)
	opts := totp.ValidateOpts{Period: totpPeriodSeconds, Digits: totpDigits, Algorithm: otp.AlgorithmSHA1}
	for step := current - totpSkew; step <= current+totpSkew; step++ {
		valid, err := totp.ValidateCustom(code, secret, time.Unix(step*totpPeriodSeconds, 0), opts)
		if err != nil || !valid {
			continue
		}
		if t.Replay == nil {
			return nil
		}
		fresh, err := t.Replay.Claim(ctx, subject+":"+strconv.FormatInt(step, 10), (2*totpSkew+2)*totpStep)
		switch {
		case err != nil:
			return fmt.Errorf("%w: %w: replay check: %w", broker.ErrTOTPInvalid, ErrTOTPVerificationUnavailable, err)
		case !fresh:
			return fmt.Errorf("%w: %w", broker.ErrTOTPInvalid, ErrTOTPReplay)
		}
		return nil
	}
	return fmt.Errorf("%w: TOTP code does not match", broker.ErrTOTPInvalid)
}

// MemoryReplay is a ReplayGuard for one replica.
type MemoryReplay struct {
	mu   sync.Mutex
	used map[string]time.Time
}

func (m *MemoryReplay) Claim(_ context.Context, key string, ttl time.Duration) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	if m.used == nil {
		m.used = map[string]time.Time{}
	}
	if len(m.used) > 1024 {
		for k, expires := range m.used {
			if now.After(expires) {
				delete(m.used, k)
			}
		}
		if len(m.used) >= 8192 {
			return false, fmt.Errorf("totp replay cache capacity reached")
		}
	}
	if exp, ok := m.used[key]; ok && !now.After(exp) {
		return false, nil
	}
	m.used[key] = now.Add(ttl)
	return true, nil
}

// NewTOTPEnrollment generates the secret and its authenticator setup QR code.
func NewTOTPEnrollment(account string) (key []byte, uri, qr string, err error) {
	return TOTPEnrollment(account, nil)
}

// TOTPEnrollment renders the otpauth:// URI and QR code for key, or for a
// new random key when key is nil; it returns the key it used.
func TOTPEnrollment(account string, key []byte) (_ []byte, uri, qr string, err error) {
	setup, err := totp.Generate(totp.GenerateOpts{
		Issuer: "airlock", AccountName: account, Period: totpPeriodSeconds, Digits: totpDigits, Secret: key,
	})
	if err != nil {
		return nil, "", "", err
	}
	key, err = totpEncoding.DecodeString(setup.Secret())
	if err != nil {
		return nil, "", "", err
	}
	image, err := setup.Image(176, 176)
	if err != nil {
		return nil, "", "", err
	}
	var payload bytes.Buffer
	if err := png.Encode(&payload, image); err != nil {
		return nil, "", "", err
	}
	return key, setup.URL(), "data:image/png;base64," + base64.StdEncoding.EncodeToString(payload.Bytes()), nil
}
