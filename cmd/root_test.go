package cmd

import (
	"log/slog"
	"strings"
	"testing"
)

func TestCommandNames(t *testing.T) {
	root := NewRoot(slog.New(slog.DiscardHandler))
	for _, args := range [][]string{{"check"}, {"tools", "list"}, {"tools", "approve"}, {"sign"}, {"plugin", "install"}, {"plugin", "upgrade"}, {"plugin", "uninstall"}, {"policy", "serve"}} {
		cmd, _, err := root.Find(args)
		if err != nil || cmd.Name() != args[len(args)-1] {
			t.Errorf("%v: %v %v", args, cmd, err)
		}
	}
	for _, old := range [][]string{{"doctor"}, {"cap", "sync"}, {"capability", "pin"}, {"control-plane", "serve"}, {"completion"}} {
		if cmd, _, err := root.Find(old); err == nil && cmd != root {
			t.Errorf("old command %v still registered", old)
		}
	}
}

func TestServeUIFlagOffByDefault(t *testing.T) {
	root := NewRoot(slog.New(slog.DiscardHandler))
	serve, _, err := root.Find([]string{"serve"})
	if err != nil {
		t.Fatal(err)
	}
	flag := serve.Flags().Lookup("ui")
	if flag == nil || flag.DefValue != "false" {
		t.Fatalf("serve --ui flag: %+v", flag)
	}
}

func TestVisibleCommands(t *testing.T) {
	root := NewRoot(slog.New(slog.DiscardHandler))
	var names []string
	for _, c := range root.Commands() {
		if !c.Hidden && c.Name() != "help" {
			names = append(names, c.Name())
		}
	}
	if got := strings.Join(names, " "); got != "serve runner stdio-bridge init check status config tools policy approval audit account sign plugin" {
		t.Errorf("commands: %s", got)
	}
}
