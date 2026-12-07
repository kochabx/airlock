package approval

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Plan documents hold the arguments of pending writes and the results of
// executed ones. With an encryption key, each document is sealed before it
// reaches the database: a fresh random salt per record derives a record key
// from the master key (HKDF-SHA256), and AES-256-GCM seals the document
// with the plan ID as additional data, so a document copied to another
// row, edited or read with another key fails to open.
//
// Stored form: "v1:" + base64(salt[16] || nonce[12] || ciphertext+tag).

const (
	sealPrefix = "v1:"
	saltSize   = 16
	sealInfo   = "airlock plan document v1"
)

var errSealed = errors.New("plan document cannot be decrypted (wrong key, tampered, or moved to another plan)")

// Sealer encrypts plan documents with one master key.
type Sealer struct{ master []byte }

// ParseEncryptionKey accepts a 32-byte key as base64 (standard or URL) or hex.
func ParseEncryptionKey(text string) (*Sealer, error) {
	text = strings.TrimSpace(text)
	for _, decode := range []func(string) ([]byte, error){
		hex.DecodeString,
		base64.StdEncoding.DecodeString, base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString, base64.RawURLEncoding.DecodeString,
	} {
		if key, err := decode(text); err == nil && len(key) == 32 {
			return &Sealer{master: key}, nil
		}
	}
	return nil, errors.New("encryption key must be 32 bytes, base64 or hex encoded")
}

func (s *Sealer) aead(salt []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, s.master, salt, sealInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts a document bound to planID.
func (s *Sealer) Seal(planID string, plain []byte) (string, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	aead, err := s.aead(salt)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := append(append(salt, nonce...), aead.Seal(nil, nonce, plain, []byte(planID))...)
	return sealPrefix + base64.StdEncoding.EncodeToString(out), nil
}

// Open decrypts a document sealed for planID.
func (s *Sealer) Open(planID, stored string) ([]byte, error) {
	payload, ok := strings.CutPrefix(stored, sealPrefix)
	if !ok {
		return nil, errSealed
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(raw) < saltSize+12+16 {
		return nil, errSealed
	}
	aead, err := s.aead(raw[:saltSize])
	if err != nil {
		return nil, err
	}
	nonce := raw[saltSize : saltSize+aead.NonceSize()]
	plain, err := aead.Open(nil, nonce, raw[saltSize+aead.NonceSize():], []byte(planID))
	if err != nil {
		return nil, errSealed
	}
	return plain, nil
}

// IsSealed reports whether a stored value was written by Seal.
func IsSealed(stored string) bool { return strings.HasPrefix(stored, sealPrefix) }

// encode is how a plan document is stored.
func (s *SQL) encode(id string, doc []byte) (string, error) {
	if s.sealer == nil {
		return string(doc), nil
	}
	return s.sealer.Seal(id, doc)
}

// decode reads documents in the configured storage format.
func (s *SQL) decode(id, stored string) ([]byte, error) {
	if s.sealer != nil {
		if !IsSealed(stored) {
			return nil, fmt.Errorf("plan %s is stored unencrypted", id)
		}
		return s.sealer.Open(id, stored)
	}
	if IsSealed(stored) {
		return nil, fmt.Errorf("plan %s is encrypted but no encryption key is configured", id)
	}
	return []byte(stored), nil
}

// Encrypt configures document encryption. require rejects a missing key.
func (s *SQL) Encrypt(sealer *Sealer, require bool) error {
	if require && sealer == nil {
		return errors.New("approval.requireEncryption needs an encryption key")
	}
	s.sealer = sealer
	return nil
}
