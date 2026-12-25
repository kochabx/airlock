package plugin

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
)

// SignatureFile is the detached signature at the root of a plugin artifact.
const SignatureFile = "plugin.sig"

// Signature algorithms.
const (
	AlgorithmEd25519 = "ed25519"
	AlgorithmMLDSA65 = "ml-dsa-65"
)

var mldsaOptions = &mldsa.Options{Context: "airlock plugin v1"}

// signatureDocument is the content of plugin.sig.
type signatureDocument struct {
	Algorithm string `json:"algorithm"`
	Digest    string `json:"digest"`
	Signature string `json:"signature"`
}

// Digest hashes every file of an artifact except plugin.sig: its path, whether
// it is executable and the SHA-256 of its content. Any change to plugin.yaml,
// policy, binaries or file modes changes the digest. Symlinks and other
// special files are rejected.
func Digest(root *os.Root) (string, error) {
	var lines []string
	var budget artifactBudget
	err := fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || path == SignatureFile {
			return budget.add(0)
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("plugin file %s is not a regular file", path)
		}
		// One line per file: a name with a line break could forge lines.
		if strings.ContainsAny(path, "\n\r") {
			return fmt.Errorf("plugin file name %q contains a line break", path)
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		file, err := root.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()
		sum := sha256.New()
		n, err := io.Copy(sum, io.LimitReader(file, maxArtifactBytes-budget.bytes+1))
		if err != nil {
			return err
		}
		if err := budget.add(n); err != nil {
			return err
		}
		mode := "-"
		if info.Mode()&0o111 != 0 {
			mode = "x"
		}
		lines = append(lines, fmt.Sprintf("%x %s %s\n", sum.Sum(nil), mode, path))
		return nil
	})
	if err != nil {
		return "", err
	}
	slices.SortFunc(lines, func(a, b string) int { return strings.Compare(a[67:], b[67:]) })
	sum := sha256.New()
	for _, line := range lines {
		sum.Write([]byte(line))
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// signedMessage binds the digest to the plugin's name.
func signedMessage(name, digest string) []byte {
	return []byte("airlock-plugin-v1\n" + name + "\n" + digest + "\n")
}

// GenerateKey creates a signing key pair: Ed25519 as PEM (PKIX public,
// PKCS#8 private) or ML-DSA-65 as base64 (public key, private seed).
func GenerateKey(algorithm string) (public, private string, err error) {
	switch algorithm {
	case AlgorithmEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", "", err
		}
		pubDER, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return "", "", err
		}
		privDER, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return "", "", err
		}
		return string(
				pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}),
			), string(
				pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}),
			), nil
	case AlgorithmMLDSA65:
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			return "", "", err
		}
		return base64.StdEncoding.EncodeToString(
				key.PublicKey().Bytes(),
			) + "\n", base64.StdEncoding.EncodeToString(
				key.Bytes(),
			) + "\n", nil
	}
	return "", "", fmt.Errorf("unknown signature algorithm %q", algorithm)
}

// Sign writes plugin.sig into the plugin directory dir with a private key
// from GenerateKey. The plugin name is read from plugin.yaml.
func Sign(dir, privateKey string, decode Decoder) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	raw, err := readPluginFile(root, "plugin.yaml", maxManifestBytes)
	if err != nil {
		return err
	}
	manifest, err := decodeManifest(raw, "", decode)
	if err != nil {
		return err
	}
	digest, err := Digest(root)
	if err != nil {
		return err
	}
	message := signedMessage(manifest.Metadata.Name, digest)
	doc := signatureDocument{Digest: "sha256:" + digest}
	var signature []byte
	if block, _ := pem.Decode([]byte(privateKey)); block != nil {
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return err
		}
		key, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return errors.New("PEM private key is not Ed25519")
		}
		doc.Algorithm = AlgorithmEd25519
		signature = ed25519.Sign(key, message)
	} else {
		seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privateKey))
		if err != nil {
			return errors.New("private key must be an Ed25519 PEM or a base64 ML-DSA-65 seed")
		}
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
		if err != nil {
			return err
		}
		doc.Algorithm = AlgorithmMLDSA65
		if signature, err = key.Sign(nil, message, crypto.SignerOpts(mldsaOptions)); err != nil {
			return err
		}
	}
	doc.Signature = base64.StdEncoding.EncodeToString(signature)
	out, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return root.WriteFile(SignatureFile, append(out, '\n'), 0o644)
}

// SignatureVerifier checks plugin.sig against a trusted public key. With
// Require, unsigned plugins are rejected; without it they load, but a
// present signature must still be valid.
type SignatureVerifier struct {
	Require bool
	ed25519 ed25519.PublicKey
	mldsa   *mldsa.PublicKey
}

// NewSignatureVerifier parses an Ed25519 PEM or base64 ML-DSA-65 public key.
func NewSignatureVerifier(publicKey string, require bool) (*SignatureVerifier, error) {
	v := &SignatureVerifier{Require: require}
	if block, _ := pem.Decode([]byte(publicKey)); block != nil {
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, err
		}
		key, ok := parsed.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("PEM public key is not Ed25519")
		}
		v.ed25519 = key
		return v, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKey))
	if err != nil {
		return nil, errors.New("public key must be an Ed25519 PEM or a base64 ML-DSA-65 key")
	}
	if v.mldsa, err = mldsa.NewPublicKey(mldsa.MLDSA65(), raw); err != nil {
		return nil, err
	}
	return v, nil
}

// Verify checks the artifact in root against plugin.sig.
func (v *SignatureVerifier) Verify(name string, root *os.Root) error {
	raw, err := readSignature(root)
	if errors.Is(err, fs.ErrNotExist) {
		if v.Require {
			return fmt.Errorf("plugin %s is not signed", name)
		}
		return nil
	}
	if err != nil {
		return err
	}
	var doc signatureDocument
	if err := json.Unmarshal(raw, &doc, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("plugin %s: invalid %s", name, SignatureFile)
	}
	digest, err := Digest(root)
	if err != nil {
		return err
	}
	if doc.Digest != "sha256:"+digest {
		return fmt.Errorf("plugin %s: files do not match the signed digest", name)
	}
	signature, err := base64.StdEncoding.DecodeString(doc.Signature)
	if err != nil {
		return fmt.Errorf("plugin %s: invalid signature encoding", name)
	}
	message := signedMessage(name, digest)
	switch {
	case doc.Algorithm == AlgorithmEd25519 && v.ed25519 != nil:
		if !ed25519.Verify(v.ed25519, message, signature) {
			return fmt.Errorf("plugin %s: signature does not verify", name)
		}
	case doc.Algorithm == AlgorithmMLDSA65 && v.mldsa != nil:
		if err := mldsa.Verify(v.mldsa, message, signature, mldsaOptions); err != nil {
			return fmt.Errorf("plugin %s: signature does not verify", name)
		}
	default:
		return fmt.Errorf("plugin %s: signed with %q, which the trusted key cannot verify", name, doc.Algorithm)
	}
	return nil
}

// maxSignatureFile bounds plugin.sig; a real one is well under 8 KiB.
const maxSignatureFile = 64 << 10
const maxManifestBytes = 1 << 20

func readSignature(root *os.Root) ([]byte, error) {
	return readPluginFile(root, SignatureFile, maxSignatureFile)
}

func readPluginFile(root *os.Root, path string, limit int64) ([]byte, error) {
	file, err := root.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, limit)
	}
	return raw, nil
}
