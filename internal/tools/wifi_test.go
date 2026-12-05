// Tests Wi-Fi scans: scope, validation, findings and saving, with a fake scan.

package tools

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"

	wifichecks "github.com/nuqs-org/nuqs/checks/wifi"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/wifi"
)

var heard = wifi.Result{
	Connected: "Home",
	APs: []model.AccessPoint{
		{SSID: "Home", BSSID: "02:00:00:00:00:01", Security: "WPA2 Personal", PMF: model.PMFNone, Connected: true},
		{SSID: "Home", BSSID: "02:00:00:00:00:02", Security: "WPA2/WPA3 Personal", PMF: model.PMFOptional},
		{SSID: "Neighbour", BSSID: "02:00:00:00:00:03", Security: "Open", PMF: model.PMFNone},
		{SSID: "Lab", BSSID: "02:00:00:00:00:04", Security: "WPA3 Personal", PMF: model.PMFRequired},
	},
}

func wifiService(res wifi.Result, err error) *Service {
	svc := newTestService(nil)
	svc.WiFiChecks = wifichecks.All
	svc.WiFiScan = func(context.Context) (wifi.Result, error) { return res, err }
	return svc
}

func TestWiFiScanKeepsOnlyScope(t *testing.T) {
	svc := wifiService(heard, nil)
	rep, err := svc.RunScan(context.Background(), ScanRequest{WiFi: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Targets) != 1 || rep.Targets[0] != "wifi:Home" {
		t.Errorf("targets %v", rep.Targets)
	}
	if len(rep.AccessPoints) != 2 || rep.OtherNetworks != 2 {
		t.Fatalf("kept %d, other %d, want 2 and 2", len(rep.AccessPoints), rep.OtherNetworks)
	}
	ids := []string{}
	for _, f := range rep.Findings {
		ids = append(ids, f.ID)
		if f.Host == "" || f.Port != 0 || f.Confidence != model.Confirmed {
			t.Errorf("finding %+v", f)
		}
	}
	want := "wifi-no-pmf|02:00:00:00:00:01|0/wifi,wifi-pmf-optional|02:00:00:00:00:02|0/wifi"
	if strings.Join(ids, ",") != want {
		t.Errorf("findings %v, want %s", ids, want)
	}
}

// macOS gives no BSSID, so a router sending one name on 2.4 and 5 GHz is
// told apart by band, and both bands are checked.
func TestWiFiScanBothBandsOnMac(t *testing.T) {
	svc := wifiService(wifi.Result{Connected: "Home", APs: []model.AccessPoint{
		{SSID: "Home", Channel: 161, Band: "5 GHz", Security: "WPA2 Personal", PMF: model.PMFNone, Inferred: true, Connected: true},
		{SSID: "Home", Channel: 4, Band: "2.4 GHz", Security: "WPA2 Personal", PMF: model.PMFNone, Inferred: true},
		{SSID: "Neighbour", Channel: 4, Band: "2.4 GHz", Security: "Open", PMF: model.PMFNone, Inferred: true},
	}}, nil)
	rep, err := svc.RunScan(context.Background(), ScanRequest{WiFi: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{}
	for _, f := range rep.Findings {
		ids = append(ids, f.ID)
	}
	want := "wifi-no-pmf|ssid:Home (5 GHz)|0/wifi,wifi-no-pmf|ssid:Home (2.4 GHz)|0/wifi"
	if len(rep.AccessPoints) != 2 || strings.Join(ids, ",") != want {
		t.Errorf("kept %d, findings %v, want %s", len(rep.AccessPoints), ids, want)
	}
}

// With names hidden by macOS a named network can't be found, and the note
// says why instead of "not heard".
func TestWiFiScanNamesHidden(t *testing.T) {
	svc := wifiService(wifi.Result{Connected: wifi.Redacted, APs: []model.AccessPoint{
		{SSID: wifi.Redacted, Channel: 161, Security: "WPA2 Personal", PMF: model.PMFNone, Inferred: true, Connected: true},
	}}, nil)
	rep, err := svc.RunScan(context.Background(), ScanRequest{WiFi: true, SSIDs: "Sohail's WiFi"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.AccessPoints) != 0 || !strings.Contains(rep.Note, "can't be found by name") {
		t.Errorf("kept %d, note %q", len(rep.AccessPoints), rep.Note)
	}
}

func TestWiFiScanNamedNetworks(t *testing.T) {
	svc := wifiService(heard, nil)
	var kinds []engine.EventKind
	rep, err := svc.RunScan(context.Background(), ScanRequest{WiFi: true, SSIDs: "Lab, 02:00:00:00:00:03"}, func(ev engine.Event) { kinds = append(kinds, ev.Kind) })
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.AccessPoints) != 2 || rep.OtherNetworks != 2 {
		t.Fatalf("kept %d, other %d", len(rep.AccessPoints), rep.OtherNetworks)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].CheckID != "wifi-open" || rep.Findings[0].Severity != model.High {
		t.Errorf("findings %+v", rep.Findings)
	}
	if len(kinds) != 2 || kinds[0] != engine.CheckDone || kinds[1] != engine.ScanDone {
		t.Errorf("events %v", kinds)
	}
}

func TestWiFiInScope(t *testing.T) {
	cases := []struct {
		name      string
		ap        model.AccessPoint
		names     []string
		connected string
		want      bool
	}{
		{"by name", model.AccessPoint{SSID: "Home"}, []string{"Home"}, "", true},
		{"by bssid", model.AccessPoint{SSID: "x", BSSID: "02:00:00:00:00:01"}, []string{"02:00:00:00:00:01"}, "", true},
		{"other", model.AccessPoint{SSID: "Neighbour"}, []string{"Home"}, "Home", false},
		{"hidden name", model.AccessPoint{}, []string{""}, "", false},
		{"redacted neighbour", model.AccessPoint{SSID: "<redacted>"}, []string{"<redacted>"}, "<redacted>", false},
		{"redacted but connected", model.AccessPoint{SSID: "<redacted>", Connected: true}, []string{"<redacted>"}, "<redacted>", true},
	}
	for _, tc := range cases {
		if got := wifiInScope(tc.ap, tc.names, tc.connected); got != tc.want {
			t.Errorf("%s: got %v", tc.name, got)
		}
	}
}

func TestWiFiValidation(t *testing.T) {
	svc := wifiService(heard, nil)
	for req, want := range map[ScanRequest]string{
		{WiFi: true, Target: "127.0.0.1"}:                   "only takes network names",
		{WiFi: true, Ports: "22"}:                           "only takes network names",
		{WiFi: true, SSHUser: "bob"}:                        "only takes network names",
		{WiFi: true, SSIDs: strings.Repeat("x", 33)}:        "at most 32",
		{WiFi: true, SSIDs: strings.Repeat("a,", 20) + "b"}: "",
	} {
		_, err := svc.ValidateScan(req)
		if want == "" {
			if err != nil {
				t.Errorf("%+v: %v", req, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%+v: got %v, want %q", req, err, want)
		}
	}
	many := make([]string, 21)
	for i := range many {
		many[i] = string(rune('a' + i))
	}
	if _, err := svc.ValidateScan(ScanRequest{WiFi: true, SSIDs: strings.Join(many, ",")}); err == nil || !strings.Contains(err.Error(), "at most 20") {
		t.Errorf("21 names: %v", err)
	}
	v, err := svc.ValidateScan(ScanRequest{WiFi: true, SSIDs: " Lab , 02:00:00:00:00:0A,Lab,"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(v.SSIDs, "|") != "Lab|02:00:00:00:00:0a" || strings.Join(v.Targets, "|") != "wifi:Lab|wifi:02:00:00:00:00:0a" {
		t.Errorf("got %+v", v)
	}

	notConnected := wifiService(wifi.Result{}, nil)
	if _, err := notConnected.ValidateScan(ScanRequest{WiFi: true}); err == nil || !strings.Contains(err.Error(), "isn't connected") {
		t.Errorf("not connected: %v", err)
	}
	broken := wifiService(wifi.Result{}, wifi.ErrNoInterface)
	if _, err := broken.ValidateScan(ScanRequest{WiFi: true}); err == nil || !strings.Contains(err.Error(), "no Wi-Fi interface") {
		t.Errorf("no interface: %v", err)
	}
}

func TestWiFiScanFails(t *testing.T) {
	svc := wifiService(heard, nil)
	v, err := svc.ValidateScan(ScanRequest{WiFi: true, SSIDs: "Home"})
	if err != nil {
		t.Fatal(err)
	}
	svc.WiFiScan = func(context.Context) (wifi.Result, error) { return wifi.Result{}, errors.New("boom") }
	if _, err := svc.RunValidated(context.Background(), v, nil); err == nil {
		t.Error("no error")
	}
}

// Without iw installed the error says how to get it, not that Nmap is missing.
func TestWiFiMissingTool(t *testing.T) {
	svc := &Service{}
	if svc.WiFiScan != nil || svc.wifiChecks() != nil || len(svc.wifiCheckInfos()) != 0 {
		t.Fatal("a bare service has no Wi-Fi checks")
	}
	err := missingTool(&exec.Error{Name: "iw", Err: exec.ErrNotFound})
	if msg := FriendlyError(err); !strings.Contains(msg, "apt install iw") {
		t.Errorf("got %q", msg)
	}
	if missingTool(nil) != nil {
		t.Error("nil should stay nil")
	}
}

func TestWiFiChecksInLibrary(t *testing.T) {
	svc := wifiService(heard, nil)
	got, ok := svc.CheckByID("wifi-no-pmf")
	if !ok || got.Services[0] != "wifi" || len(got.References) == 0 {
		t.Fatalf("got %+v %v", got, ok)
	}
	if len(svc.FilterChecks("wifi")) != 4 {
		t.Errorf("filter wifi = %d", len(svc.FilterChecks("wifi")))
	}
}

// A Wi-Fi scan started like a web scan runs, finishes and is saved.
func TestWiFiScanInBackground(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	m := &Scans{Service: wifiService(heard, nil), Store: st}
	if _, err := m.Start(NewScan{Kind: "quick", Settings: ScanRequest{WiFi: true}}); err == nil {
		t.Error("quick with wifi should be refused")
	}
	if _, err := m.Start(NewScan{Kind: "wifi", Settings: ScanRequest{Target: "127.0.0.1"}}); err == nil {
		t.Error("wifi without wifi set should be refused")
	}
	s, err := m.Start(NewScan{Kind: "wifi", Settings: ScanRequest{WiFi: true}})
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "Wi-Fi: Home" || s.Phase != "Listening for Wi-Fi networks" || s.KindName() != "Wi-Fi scan" {
		t.Errorf("started %+v", s)
	}
	s = waitFor(t, m, s.ID, finished)
	if s.Status != ScanCompleted || len(s.Report.AccessPoints) != 2 || len(s.Report.Findings) != 2 {
		t.Fatalf("finished %+v", s)
	}
	runs, err := st.Runs(0)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs %v %v", runs, err)
	}
	r, err := st.Run(runs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Report.AccessPoints) != 2 || r.Report.AccessPoints[0] != heard.APs[0] || len(r.Report.Findings) != 2 {
		t.Errorf("saved %+v", r.Report)
	}
}
