// "nuqs scan --wifi": checks the Wi-Fi networks this computer hears.

package cli

import (
	"context"
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/tools"
)

// hostOnlyFlags are the scan flags that only make sense for hosts.
var hostOnlyFlags = []string{"p", "Pn", "discovery", "udp", "ping-only", "ssh-user", "force", "nmap"}

func (a *App) scanWiFi(ctx context.Context, fs *flag.FlagSet, specs []string, ssids string, asJSON, noSave bool, keep int, failOn string, failAt model.Severity) int {
	var wrong []string
	fs.Visit(func(f *flag.Flag) {
		if slices.Contains(hostOnlyFlags, f.Name) {
			wrong = append(wrong, "-"+f.Name)
		}
	})
	if len(specs) > 0 {
		fmt.Fprintln(a.Stderr, "--wifi checks Wi-Fi networks, not hosts. Name the networks with --ssid instead of giving targets.")
		return ExitUsage
	}
	if len(wrong) > 0 {
		fmt.Fprintf(a.Stderr, "%s only work for host scans, drop them with --wifi.\n", strings.Join(wrong, ", "))
		return ExitUsage
	}
	svc := &tools.Service{Version: a.Version, WiFiChecks: a.WiFiChecks, WiFiScan: a.WiFiScan, DataDir: a.dataDir()}
	scan, err := svc.ValidateScan(tools.ScanRequest{WiFi: true, SSIDs: ssids})
	if err != nil {
		fmt.Fprintln(a.Stderr, tools.FriendlyError(err))
		return ExitUsage
	}
	if !asJSON {
		fmt.Fprintln(a.Stderr, "Listening for Wi-Fi networks, nothing is sent...")
	}
	rep, err := svc.RunValidated(ctx, scan, nil)
	if rep == nil {
		fmt.Fprintln(a.Stderr, "error:", tools.FriendlyError(err))
		return ExitError
	}
	if err := a.printReport(rep, asJSON); err != nil {
		return ExitError
	}
	if !noSave {
		a.saveScan(ctx, "wifi", scan.Targets, rep, nil, scanSettings{WiFi: true, SSIDs: strings.Join(scan.SSIDs, ",")}, keep)
	}
	if failOn != "" {
		if n := countAtLeast(rep, failAt); n > 0 {
			fmt.Fprintf(a.Stderr, "Failing because of --fail-on %s: %d finding(s) at %s or above.\n", failAt, n, failAt)
			return ExitFindings
		}
	}
	return ExitOK
}
