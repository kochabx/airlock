package app

import (
	"os"
	"testing"
)

// TestMain keeps the default SQLite store out of the developer's home
// directory; writeConfig gives each gateway test its own.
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
