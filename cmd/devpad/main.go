package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/Sagox/devpad/internal/cli"
)

func main() {
	stdinIsTTY := isCharDevice(os.Stdin)
	stdoutIsTTY := isCharDevice(os.Stdout)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := cli.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, stdinIsTTY, stdoutIsTTY)
	stop()
	os.Exit(code)
}

func isCharDevice(f *os.File) bool {
	if f == nil {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}
