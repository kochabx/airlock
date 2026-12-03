// Command airlock routes MCP tools through a policy-controlled gateway.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"airlock/cmd"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := cmd.NewRoot(logger).ExecuteContext(ctx)
	stop()
	if err != nil {
		logger.Error("airlock stopped", "error", err)
		os.Exit(1)
	}
}
