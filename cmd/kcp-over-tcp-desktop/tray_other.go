//go:build !windows

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"kcp-over-tcp-desktop/internal/app"
)

func acquireSingleInstance(_ string) (func(), bool) {
	return func() {}, false
}

func runEventLoop(ctx context.Context, cancel context.CancelFunc, _, _ string, _ *app.Controller) {
	sigCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-sigCtx.Done()
	cancel()
}
