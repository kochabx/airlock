package policy

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Policy bundles can carry a detached ML-DSA-65 signature next to OPA's own
// RS256 bundle signature. With a configured ML-DSA public key the gateway
// requires both, so a bundle stays trustworthy even if RSA is broken.

var mldsaOptions = &mldsa.Options{Context: "airlock policy bundle v1"}

func decodeKey(text string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(text))
}

// GenerateMLDSAKey returns a base64 public key and private seed.
func GenerateMLDSAKey() (public, private string, err error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(
			key.PublicKey().Bytes(),
		), base64.StdEncoding.EncodeToString(
			key.Bytes(),
		), nil
}

// SignDetached signs a bundle with a base64 ML-DSA-65 private seed.
func SignDetached(bundle []byte, private string) (string, error) {
	seed, err := decodeKey(private)
	if err != nil {
		return "", errors.New("ML-DSA private key must be base64")
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return "", err
	}
	signature, err := key.Sign(nil, bundle, mldsaOptions)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

// VerifyDetached checks a bundle against a base64 signature and public key.
func VerifyDetached(bundle []byte, signature, public string) error {
	raw, err := decodeKey(public)
	if err != nil {
		return errors.New("ML-DSA public key must be base64")
	}
	key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
	if err != nil {
		return err
	}
	sig, err := decodeKey(signature)
	if err != nil {
		return errors.New("ML-DSA signature must be base64")
	}
	if err := mldsa.Verify(key, bundle, sig, mldsaOptions); err != nil {
		return fmt.Errorf("ML-DSA bundle signature: %w", err)
	}
	return nil
}
