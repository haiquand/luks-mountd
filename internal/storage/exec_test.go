package storage

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestOSRunnerSuccessAndStdin(t *testing.T) {
	t.Parallel()

	r := OSRunner{}
	res, err := r.Run(context.Background(), []byte("hello-stdin"), "cat")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", res.ExitCode)
	}
	if string(res.Stdout) != "hello-stdin" {
		t.Fatalf("expected stdout %q, got %q", "hello-stdin", string(res.Stdout))
	}
}

func TestOSRunnerNonZeroExitCode(t *testing.T) {
	t.Parallel()

	r := OSRunner{}
	res, err := r.Run(context.Background(), nil, "false")
	if err == nil {
		t.Fatalf("expected error from false command")
	}
	if res.ExitCode != 1 {
		t.Fatalf("expected exit code 1, got %d", res.ExitCode)
	}
}

func TestOSRunnerContextCancel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	r := OSRunner{}
	_, err := r.Run(ctx, nil, "sleep", "5")
	if err == nil {
		t.Fatalf("expected context cancellation error")
	}
	if !strings.Contains(ctx.Err().Error(), "deadline exceeded") {
		t.Fatalf("expected deadline exceeded, got %v", ctx.Err())
	}
}
