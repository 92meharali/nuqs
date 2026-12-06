// Runs the outside tools (Nuclei, Katana, Docker) and turns their failures into readable errors.

package webscan

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"
)

// Runner runs one outside program. In real scans it's ExecRunner, in tests
// it's a fake that prints saved output.
type Runner interface {
	// LookPath says where a program is, or returns an error when it isn't installed.
	LookPath(name string) (string, error)
	// Run runs the program with stdin as its input and copies its output to stdout.
	Run(ctx context.Context, name string, args []string, stdin io.Reader, stdout io.Writer) error
}

// ExecRunner runs the real programs from PATH.
type ExecRunner struct{}

// LookPath finds the program in PATH.
func (ExecRunner) LookPath(name string) (string, error) { return exec.LookPath(name) }

// Run runs the program. If it fails, the error includes the end of what it
// wrote to stderr, so the user can see why.
func (ExecRunner) Run(ctx context.Context, name string, args []string, stdin io.Reader, stdout io.Writer) error {
	var stderr tail
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 5 * time.Second // don't wait forever on output after the program is killed
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return fmt.Errorf("%s failed: %w: %s", name, err, msg)
		}
		return fmt.Errorf("%s failed: %w", name, err)
	}
	return nil
}

// tailSize is how much of a program's stderr we keep for its error message.
const tailSize = 500

// tail keeps the last tailSize bytes written to it. The tools print a lot
// of progress to stderr, and only the end says why they stopped.
type tail struct{ buf bytes.Buffer }

// Write keeps the end of what was written.
func (t *tail) Write(p []byte) (int, error) {
	t.buf.Write(p)
	if extra := t.buf.Len() - tailSize; extra > 0 {
		t.buf.Next(extra)
	}
	return len(p), nil
}

func (t *tail) String() string { return t.buf.String() }
