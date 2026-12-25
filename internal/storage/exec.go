package storage

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
)

// CmdResult holds the captured output and exit status of an external command.
// Callers handling secret stdout (such as decrypted config) must clear Stdout
// after use.
type CmdResult struct {
	Stdout   []byte
	Stderr   []byte
	ExitCode int
}

// Runner abstracts external command execution so storage and SMART logic can
// be thoroughly unit-tested without invoking host binaries.
type Runner interface {
	Run(ctx context.Context, stdin []byte, name string, args ...string) (CmdResult, error)
}

// OSRunner executes commands directly via os/exec without any shell wrapper.
type OSRunner struct{}

// Run executes name with explicit args. If stdin is non-empty, it is piped to
// the process standard input directly from the byte slice.
func (OSRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) (CmdResult, error) {
	cmd := exec.CommandContext(ctx, name, args...)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if len(stdin) > 0 {
		cmd.Stdin = bytes.NewReader(stdin)
	}

	err := cmd.Run()
	res := CmdResult{
		Stdout: stdout.Bytes(),
		Stderr: stderr.Bytes(),
	}

	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
		}
		return res, err
	}

	return res, nil
}
