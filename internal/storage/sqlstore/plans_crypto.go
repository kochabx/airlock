package sqlstore

import (
	"errors"
	"fmt"
)

// encode is how a plan document is stored.
func (s *PlanStore) encode(id string, doc []byte) (string, error) {
	if s.sealer == nil {
		return string(doc), nil
	}
	return s.sealer.Seal(id, doc)
}

// decode reads documents in the configured storage format.
func (s *PlanStore) decode(id, stored string) ([]byte, error) {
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
func (s *PlanStore) Encrypt(sealer *Sealer, require bool) error {
	if require && sealer == nil {
		return errors.New("plan encryption requires secretKey")
	}
	s.sealer = sealer
	return nil
}
