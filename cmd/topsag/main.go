package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/Darley-Wey/topsag-cli/v2/internal/cli"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := cli.New(version).ExecuteContext(ctx)
	stop()
	if err == nil {
		return
	}
	code := 1
	var remote *cli.ExitError
	if errors.As(err, &remote) {
		code = remote.Code
		if remote.Err != nil {
			fmt.Fprintln(os.Stderr, "Error:", remote.Err)
		}
	} else {
		fmt.Fprintln(os.Stderr, "Error:", err)
	}
	if errors.Is(err, context.Canceled) {
		code = 130
	}
	if code < 1 || code > 255 {
		code = 255
	}
	os.Exit(code)
}
