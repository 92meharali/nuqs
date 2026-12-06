// Runs a Wi-Fi scan: lists the networks this computer hears, keeps the ones
// in scope and runs the Wi-Fi checks on them.

package tools

import (
	"context"
	"errors"
	"net"
	"os/exec"
	"slices"
	"strings"
	"time"

	wifichecks "github.com/nuqs-org/nuqs/checks/wifi"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/wifi"
)

// WiFiTargetPrefix marks a Wi-Fi scan's targets, like "wifi:Home", so they
// never look like a host name.
const WiFiTargetPrefix = "wifi:"

// maxSSIDs is how many networks one Wi-Fi scan can name.
const maxSSIDs = 20

// wifiScan lists the networks this computer hears, through WiFiScan in tests.
func (s *Service) wifiScan(ctx context.Context) (wifi.Result, error) {
	if s.WiFiScan != nil {
		return s.WiFiScan(ctx)
	}
	res, err := wifi.Scan(ctx, wifi.ExecRunner{})
	return res, missingTool(err)
}

// missingTool turns "iw isn't installed" into how to install it. Without
// this the user would read that Nmap is missing.
func missingTool(err error) error {
	if errors.Is(err, exec.ErrNotFound) {
		return errors.New("couldn't run iw, which Nuqs uses to list Wi-Fi networks. Install it with your package manager (e.g. sudo apt install iw)")
	}
	return err
}

// validateWiFi checks a Wi-Fi scan's settings. With no networks named, the
// scope is the network this computer is on.
func (s *Service) validateWiFi(req ScanRequest) (ValidatedScan, error) {
	if strings.TrimSpace(req.Target) != "" || strings.TrimSpace(req.Ports) != "" || req.TopPorts != 0 ||
		req.UDP || req.PingOnly || strings.TrimSpace(req.SSHUser) != "" || req.Web || req.WebFuzz || req.WebZAP {
		return ValidatedScan{}, &ValidationError{Message: "A Wi-Fi scan only takes network names, leave the target, ports, UDP, SSH and web test settings empty."}
	}
	var names []string
	for _, n := range strings.Split(req.SSIDs, ",") {
		n = strings.TrimSpace(n)
		if mac, err := net.ParseMAC(n); err == nil && len(mac) == 6 {
			n = mac.String() // a BSSID, lower case like the scan shows it
		}
		if n == "" || slices.Contains(names, n) {
			continue
		}
		if len(n) > 32 {
			return ValidatedScan{}, &ValidationError{Message: "A Wi-Fi network name is at most 32 characters."}
		}
		names = append(names, n)
	}
	if len(names) > maxSSIDs {
		return ValidatedScan{}, &ValidationError{Message: "Name at most 20 Wi-Fi networks in one scan."}
	}
	if len(names) == 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, err := s.wifiScan(ctx)
		if err != nil {
			return ValidatedScan{}, &ValidationError{Message: "Couldn't list Wi-Fi networks: " + err.Error()}
		}
		if res.Connected == "" {
			return ValidatedScan{}, &ValidationError{Message: "This computer isn't connected to Wi-Fi. Name the networks to check, like --ssid \"Home\"."}
		}
		names = []string{res.Connected}
	}
	targets := make([]string, len(names))
	for i, n := range names {
		targets[i] = WiFiTargetPrefix + n
	}
	return ValidatedScan{WiFi: true, SSIDs: names, Targets: targets}, nil
}

// runWiFi lists the networks, keeps the ones in scope and checks them.
// Networks out of scope are only counted, so a neighbour's network is never
// reported on or saved.
func (s *Service) runWiFi(ctx context.Context, scan ValidatedScan, onEvent func(engine.Event)) (*engine.Report, error) {
	emit := func(ev engine.Event) {
		if onEvent != nil {
			onEvent(ev)
		}
	}
	rep := &engine.Report{Targets: scan.Targets, Started: time.Now(), Hosts: []model.Host{}, Findings: []model.Finding{}, Errors: []engine.CheckError{}}
	res, err := s.wifiScan(ctx)
	if err != nil {
		return nil, err
	}
	rep.Note = res.Note
	rep.AccessPoints = []model.AccessPoint{}
	checks := s.wifiChecks()
	for _, ap := range res.APs {
		if !wifiInScope(ap, scan.SSIDs, res.Connected) {
			rep.OtherNetworks++
			continue
		}
		rep.AccessPoints = append(rep.AccessPoints, ap)
		for _, c := range checks {
			r := c.Run(ap)
			if r == nil {
				continue
			}
			info := c.Info()
			f := model.Finding{
				ID: model.FindingID(ap.Key(), info.ID, 0, "wifi"), CheckID: info.ID, Title: info.Title, Protocol: "wifi",
				Severity: info.Severity, Confidence: r.Confidence, Host: ap.Key(), Evidence: r.Evidence, Fix: info.Fix,
			}
			if f.Confidence == "" {
				f.Confidence = model.Confirmed
			}
			rep.Findings = append(rep.Findings, f)
			emit(engine.Event{Kind: engine.CheckDone, Finding: &f})
		}
	}
	// Nothing in scope: say why, a hidden name is never "not heard".
	switch {
	case len(rep.AccessPoints) > 0:
	case slices.ContainsFunc(res.APs, func(ap model.AccessPoint) bool { return ap.SSID == wifi.Redacted }):
		rep.Note = "macOS hides network names from command-line tools, so networks can't be found by name. Leave the networks empty to check the one this computer is on, or scan from Linux to find them by name."
	default:
		rep.Note = strings.TrimSpace(rep.Note + " None of these networks were heard. Check the names, and that this computer is in range.")
	}
	rep.Finished = time.Now()
	emit(engine.Event{Kind: engine.ScanDone, Count: len(rep.Findings)})
	return rep, nil
}

// wifiInScope reports whether the scan should check ap: its BSSID or name
// was given, or it's the network this computer is on and that was given.
// macOS shows names to command-line tools as "<redacted>", so a name
// only counts when it's real.
func wifiInScope(ap model.AccessPoint, names []string, connected string) bool {
	if ap.BSSID != "" && slices.Contains(names, ap.BSSID) {
		return true
	}
	if ap.SSID != "" && ap.SSID != wifi.Redacted && slices.Contains(names, ap.SSID) {
		return true
	}
	return ap.Connected && connected != "" && slices.Contains(names, connected)
}

func (s *Service) wifiChecks() []wifichecks.Check {
	if s.WiFiChecks == nil {
		return nil
	}
	return s.WiFiChecks()
}

// wifiCheckInfos lists the Wi-Fi checks for the check library.
func (s *Service) wifiCheckInfos() []CheckInfo {
	all := s.wifiChecks()
	items := make([]CheckInfo, 0, len(all))
	for _, c := range all {
		info := c.Info()
		items = append(items, CheckInfo{
			ID: info.ID, Severity: info.Severity.String(), Title: info.Title, Description: info.Description,
			Fix: info.Fix, Ports: []int{}, Services: []string{"wifi"}, References: info.References,
		})
	}
	return items
}
