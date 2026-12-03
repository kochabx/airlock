package cmd

import (
	"log/slog"
	"testing"
)

func TestCommandNames(t *testing.T) {
	root := NewRoot(slog.New(slog.DiscardHandler))
	for _, args := range [][]string{{"check"}, {"exports", "sync"}, {"exports", "pin"}} {
		cmd, _, err := root.Find(args)
		if err != nil || cmd.Name() != args[len(args)-1] {
			t.Errorf("%v: %v %v", args, cmd, err)
		}
	}
	for _, old := range [][]string{{"doctor"}, {"cap", "sync"}, {"capability", "pin"}} {
		if cmd, _, err := root.Find(old); err == nil && cmd != root {
			t.Errorf("old command %v still registered", old)
		}
	}
}
