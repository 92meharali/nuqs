// Tests "nuqs scan --wifi" with a fake Wi-Fi scan.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	wifichecks "github.com/nuqs-org/nuqs/checks/wifi"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/wifi"
)

func wifiApp(t *testing.T, res wifi.Result, err error) (*App, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	app, out, errOut := newApp(t, &fakeRunner{})
	app.WiFiChecks = wifichecks.All
	app.WiFiScan = func(context.Context) (wifi.Result, error) { return res, err }
	return app, out, errOut
}

var heard = wifi.Result{
	Connected: "Home",
	Note:      "Showing the networks from the system's last Wi-Fi scan.",
	APs: []model.AccessPoint{
		{SSID: "Home", BSSID: "02:00:00:00:00:01", Channel: 36, Signal: -48, Security: "WPA2 Personal", PMF: model.PMFNone, Connected: true},
		{SSID: "Neighbour", BSSID: "02:00:00:00:00:03", Security: "Open", PMF: model.PMFNone},
	},
}

func TestScanWiFi(t *testing.T) {
	app, out, errOut := wifiApp(t, heard, nil)
	if code := app.Run(context.Background(), []string{"scan", "--wifi"}); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{"Checked Wi-Fi Home", "1 checked, 1 others heard and not shown", "Note: Showing", "Home (connected)", "02:00:00:00:00:01", "36", "-48 dBm", "WPA2 Personal", "none", "possible", "wifi-no-pmf"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output is missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out.String(), "Neighbour") {
		t.Errorf("a network out of scope was shown:\n%s", out)
	}
	if !strings.Contains(errOut.String(), "Saved as scan 1") {
		t.Errorf("not saved: %s", errOut)
	}

	// The second scan says what changed since the first.
	errOut.Reset()
	if code := app.Run(context.Background(), []string{"scan", "--wifi", "--ssid", "Home"}); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(errOut.String(), "Since scan 1") {
		t.Errorf("no diff line: %s", errOut)
	}
	out.Reset()
	if code := app.Run(context.Background(), []string{"history"}); code != ExitOK || !strings.Contains(out.String(), "wifi:Home") {
		t.Errorf("history: %s", out)
	}
}

func TestScanWiFiJSONAndFailOn(t *testing.T) {
	app, out, errOut := wifiApp(t, heard, nil)
	code := app.Run(context.Background(), []string{"scan", "--ssid", "Neighbour", "--json", "--no-save", "--fail-on", "high"})
	if code != ExitFindings {
		t.Fatalf("exit %d, want %d: %s", code, ExitFindings, errOut)
	}
	var rep engine.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.AccessPoints) != 1 || rep.AccessPoints[0].SSID != "Neighbour" || rep.Findings[0].CheckID != "wifi-open" {
		t.Errorf("got %+v", rep)
	}
	if strings.Contains(errOut.String(), "Saved") || strings.Contains(errOut.String(), "Listening") {
		t.Errorf("stderr: %s", errOut)
	}
}

func TestScanWiFiNotHeard(t *testing.T) {
	app, out, _ := wifiApp(t, heard, nil)
	if code := app.Run(context.Background(), []string{"scan", "--wifi", "--ssid", "Office", "--no-save"}); code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(out.String(), "None of these networks were heard") || !strings.Contains(out.String(), "No findings") {
		t.Errorf("output:\n%s", out)
	}
}

func TestScanWiFiUsage(t *testing.T) {
	cases := map[string][]string{
		"target":          {"scan", "--wifi", "10.0.0.1"},
		"host flag":       {"scan", "--wifi", "-p", "22"},
		"two host flags":  {"scan", "--wifi", "--udp", "--Pn"},
		"long name":       {"scan", "--wifi", "--ssid", strings.Repeat("x", 40)},
		"not on any wifi": {"scan", "--wifi"},
	}
	for name, args := range cases {
		res := heard
		if name == "not on any wifi" {
			res = wifi.Result{}
		}
		app, _, errOut := wifiApp(t, res, nil)
		if code := app.Run(context.Background(), args); code != ExitUsage {
			t.Errorf("%s: exit %d, want usage: %s", name, code, errOut)
		}
	}
}

func TestScanWiFiFails(t *testing.T) {
	app, _, errOut := wifiApp(t, heard, nil)
	calls := 0
	app.WiFiScan = func(context.Context) (wifi.Result, error) {
		calls++
		if calls > 1 {
			return wifi.Result{}, errors.New("boom")
		}
		return heard, nil
	}
	if code := app.Run(context.Background(), []string{"scan", "--wifi"}); code != ExitError || !strings.Contains(errOut.String(), "boom") {
		t.Errorf("exit %d: %s", code, errOut)
	}
}
