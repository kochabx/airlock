// Command airlock routes MCP tools through a policy-controlled gateway.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/kochabx/airlock/cmd"
)

func main() {
	logger := cmd.NewLogger()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := cmd.NewRoot(logger).ExecuteContext(ctx)
	stop()
	if err != nil {
		logger.Error("airlock stopped", "error", err)
		os.Exit(cmd.ExitCode(err))
	}
}
