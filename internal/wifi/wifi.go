// Package wifi lists the Wi-Fi networks this computer can hear, without
// sending anything. It reads what the operating system already knows from the
// beacons access points broadcast: iw on Linux, system_profiler on macOS.
package wifi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

// ErrUnsupported is returned on systems Nuqs can't list Wi-Fi networks on.
var ErrUnsupported = errors.New("only Linux (with iw) and macOS can list Wi-Fi networks")

// ErrNoInterface is returned when the computer has no Wi-Fi interface.
var ErrNoInterface = errors.New("this computer has no Wi-Fi interface")

// Redacted is the name macOS shows for every network to command-line tools.
const Redacted = "<redacted>"

// Result is what one Wi-Fi scan heard.
type Result struct {
	APs []model.AccessPoint
	// Connected is the name of the network this computer is on, empty if none.
	Connected string
	// Note says when the list may be incomplete, like when iw could only
	// read the last scan because Nuqs isn't running as root.
	Note string
}

// Runner runs a command and returns what it printed. Tests swap it out so
// they don't need Wi-Fi hardware.
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
}

// ExecRunner runs real commands.
type ExecRunner struct{}

// Run executes the command and returns its stdout. If it fails, the error
// includes the end of its stderr so the user can see why.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		if msg != "" {
			return nil, fmt.Errorf("%s failed: %w: %s", name, err, msg)
		}
		return nil, fmt.Errorf("%s failed: %w", name, err)
	}
	return stdout.Bytes(), nil
}

// Scan lists the networks this computer can hear right now.
func Scan(ctx context.Context, r Runner) (Result, error) {
	return scanOn(ctx, r, runtime.GOOS)
}

func scanOn(ctx context.Context, r Runner, goos string) (Result, error) {
	switch goos {
	case "linux":
		return scanLinux(ctx, r)
	case "darwin":
		return scanMac(ctx, r)
	default:
		return Result{}, ErrUnsupported
	}
}

// channel turns a frequency in MHz into its Wi-Fi channel number.
// band names the band a frequency in MHz is in.
func band(mhz int) string {
	switch {
	case mhz >= 2400 && mhz < 2500:
		return "2.4 GHz"
	case mhz >= 5000 && mhz < 5925:
		return "5 GHz"
	case mhz >= 5925 && mhz <= 7125:
		return "6 GHz"
	}
	return ""
}

func channel(mhz int) int {
	switch {
	case mhz == 2484:
		return 14
	case mhz >= 2412 && mhz < 2484:
		return (mhz - 2407) / 5
	case mhz >= 5955 && mhz <= 7115: // 6 GHz
		return (mhz - 5950) / 5
	case mhz >= 5000 && mhz < 5955:
		return (mhz - 5000) / 5
	}
	return 0
}
