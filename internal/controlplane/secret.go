package controlplane

import (
	"fmt"
	"os"
)

type SecretProvider interface{ Get(string) (string, error) }
type EnvSecrets struct{}

func (EnvSecrets) Get(name string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("missing secret environment variable %q", name)
	}
	return value, nil
}
