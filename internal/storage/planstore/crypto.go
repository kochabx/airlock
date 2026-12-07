package planstore

import (
	"errors"
	"fmt"

	"github.com/kochabx/airlock/internal/storage/seal"
)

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
		if !seal.IsSealed(stored) {
			return nil, fmt.Errorf("plan %s is stored unencrypted", id)
		}
		return s.sealer.Open(id, stored)
	}
	if seal.IsSealed(stored) {
		return nil, fmt.Errorf("plan %s is encrypted but no encryption key is configured", id)
	}
	return []byte(stored), nil
}

// Encrypt configures document encryption. require rejects a missing key.
func (s *SQL) Encrypt(sealer *seal.Sealer, require bool) error {
	if require && sealer == nil {
		return errors.New("approval.requireEncryption needs an encryption key")
	}
	s.sealer = sealer
	return nil
}
