package controlplane

import (
	"os"
	"testing"
)

// TestMain keeps the default SQLite path (approval.store defaults to
// sqlite) out of the developer's home directory.
func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "airlock-state-")
	if err != nil {
		panic(err)
	}
	os.Setenv("XDG_STATE_HOME", dir)
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}
