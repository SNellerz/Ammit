package source

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const defaultCommandTimeout = 30 * time.Second

// runCommand runs a read-only helper CLI under a deadline and returns its
// stdout and trimmed stderr.
func runCommand(ctx context.Context, timeout time.Duration, path string, args ...string) ([]byte, string, error) {
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, path, args...)
	// Do not wait forever on grandchildren that inherited the output pipes.
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return nil, "", fmt.Errorf("timed out after %s", timeout)
	}
	return output, strings.TrimSpace(stderr.String()), err
}
