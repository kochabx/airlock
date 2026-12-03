package approval

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
	"airlock/internal/broker"
)

// RFC 6238 parameters every authenticator app uses by default.
const (
	totpStep   = 30 * time.Second
	totpDigits = 6
	// totpSkew accepts the previous and next step for clock drift.
	totpSkew = 1
)

// TOTP checks a reviewer's second factor before an approval counts. Codes
// are bound to the reviewer subject and usable once per time step.
type TOTP struct {
	// Secrets maps a reviewer subject to its decoded shared secret.
	Secrets map[string][]byte
	// Require rejects reviewers without a secret and requests without a
	// code. Without it, only reviewers that have a secret must send one.
	Require bool
	Replay  ReplayGuard
	Now     func() time.Time
}

// ReplayGuard remembers used codes. Claim reports false when key was
// already claimed within ttl.
type ReplayGuard interface {
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

// DecodeTOTPSecret parses a base32 secret as authenticator apps show it:
// case-insensitive, spaces and padding optional. At least 80 bits.
func DecodeTOTPSecret(text string) ([]byte, error) {
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(strings.TrimSpace(text)))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return nil, errors.New("TOTP secret is not base32")
	}
	if len(key) < 10 {
		return nil, errors.New("TOTP secret is shorter than 80 bits")
	}
	return key, nil
}

// TOTPCode is the RFC 6238 code (HMAC-SHA1, 6 digits) for a time step.
func TOTPCode(key []byte, step int64) string {
	mac := hmac.New(sha1.New, key)
	_ = binary.Write(mac, binary.BigEndian, step)
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, value%1_000_000)
}

// Verify checks code for subject. It returns nil when no code is needed,
// and an error wrapping broker.ErrTOTPInvalid otherwise.
func (t *TOTP) Verify(ctx context.Context, subject, code string) error {
	if t == nil {
		return nil
	}
	key, ok := t.Secrets[subject]
	if !ok {
		if t.Require {
			return fmt.Errorf("%w: reviewer has no TOTP secret", broker.ErrTOTPInvalid)
		}
		return nil
	}
	code = strings.TrimSpace(code)
	if len(code) != totpDigits || strings.Trim(code, "0123456789") != "" {
		return fmt.Errorf("%w: a %d-digit TOTP code is required", broker.ErrTOTPInvalid, totpDigits)
	}
	now := time.Now
	if t.Now != nil {
		now = t.Now
	}
	current := now().Unix() / int64(totpStep/time.Second)
	for step := current - totpSkew; step <= current+totpSkew; step++ {
		if subtle.ConstantTimeCompare([]byte(TOTPCode(key, step)), []byte(code)) != 1 {
			continue
		}
		if t.Replay == nil {
			return nil
		}
		fresh, err := t.Replay.Claim(ctx, subject+":"+strconv.FormatInt(step, 10), (2*totpSkew+2)*totpStep)
		switch {
		case err != nil:
			return fmt.Errorf("%w: replay check unavailable: %v", broker.ErrTOTPInvalid, err)
		case !fresh:
			return fmt.Errorf("%w: TOTP code already used", broker.ErrTOTPInvalid)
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
	for k, expires := range m.used {
		if now.After(expires) {
			delete(m.used, k)
		}
	}
	if _, ok := m.used[key]; ok {
		return false, nil
	}
	m.used[key] = now.Add(ttl)
	return true, nil
}

// RedisReplay shares used codes between replicas.
type RedisReplay struct {
	Client *redis.Client
	Prefix string
}

func (r RedisReplay) Claim(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	return r.Client.SetNX(ctx, r.Prefix+"totp:"+key, 1, ttl).Result()
}
