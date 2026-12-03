package cmd

import (
	"log/slog"
	"testing"
)

func TestCommandNames(t *testing.T) {
	root := NewRoot(slog.New(slog.DiscardHandler))
	for _, args := range [][]string{{"check"}, {"cap", "sync"}, {"cap", "pin"}, {"capability", "sync"}} {
		cmd, _, err := root.Find(args)
		if err != nil || cmd.Name() != args[len(args)-1] && cmd.Name() != "capability" {
			t.Errorf("%v: %v %v", args, cmd, err)
		}
	}
	if cmd, _, err := root.Find([]string{"doctor"}); err == nil && cmd != root {
		t.Error("old doctor command still registered")
	}
}
