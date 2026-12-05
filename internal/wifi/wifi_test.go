// Tests the iw and system_profiler readers on saved output, with no Wi-Fi.

package wifi

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/nuqs-org/nuqs/internal/model"
)

// fakeRunner answers each command from a map keyed by the whole command line.
type fakeRunner struct {
	out   map[string]string
	errs  map[string]error
	calls []string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	cmd := strings.Join(append([]string{name}, args...), " ")
	f.calls = append(f.calls, cmd)
	if err := f.errs[cmd]; err != nil {
		return nil, err
	}
	out, ok := f.out[cmd]
	if !ok {
		return nil, errors.New("unexpected command " + cmd)
	}
	return []byte(out), nil
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func byBSSID(aps []model.AccessPoint) map[string]model.AccessPoint {
	m := map[string]model.AccessPoint{}
	for _, ap := range aps {
		m[ap.BSSID] = ap
	}
	return m
}

func TestLinux(t *testing.T) {
	r := &fakeRunner{out: map[string]string{
		"iw dev":            read(t, "iw-dev.txt"),
		"iw dev wlan0 scan": read(t, "iw-scan.txt"),
	}}
	res, err := scanOn(context.Background(), r, "linux")
	if err != nil {
		t.Fatal(err)
	}
	if res.Connected != "Home" || res.Note != "" {
		t.Errorf("connected %q note %q", res.Connected, res.Note)
	}
	if len(res.APs) != 9 {
		t.Fatalf("got %d access points, want 9", len(res.APs))
	}
	want := map[string]model.AccessPoint{
		"02:00:00:00:00:01": {SSID: "Home", Channel: 36, Band: "5 GHz", Signal: -48, Security: "WPA2 Personal", PMF: model.PMFNone, Connected: true},
		"02:00:00:00:00:02": {SSID: "Home", Channel: 6, Band: "2.4 GHz", Signal: -61, Security: "WPA2/WPA3 Personal", PMF: model.PMFOptional},
		"02:00:00:00:00:03": {SSID: "Office WPA3", Channel: 1, Band: "6 GHz", Signal: -70, Security: "WPA3 Personal", PMF: model.PMFRequired},
		"02:00:00:00:00:04": {SSID: "Cafe", Channel: 1, Band: "2.4 GHz", Signal: -80, Security: "Open", PMF: model.PMFNone},
		"02:00:00:00:00:05": {SSID: "", Channel: 11, Band: "2.4 GHz", Signal: -82, Security: "WEP", PMF: model.PMFNone},
		"02:00:00:00:00:06": {SSID: "Legacy", Channel: 14, Band: "2.4 GHz", Signal: -85, Security: "WPA/WPA2 Personal", PMF: model.PMFNone},
		"02:00:00:00:00:07": {SSID: "Corp", Channel: 100, Band: "5 GHz", Signal: -66, Security: "WPA2 Enterprise", PMF: model.PMFOptional},
		"02:00:00:00:00:08": {SSID: "Guest", Channel: 1, Band: "2.4 GHz", Signal: -75, Security: "Enhanced Open", PMF: model.PMFRequired},
		"02:00:00:00:00:09": {SSID: "OldWPA", Channel: 3, Band: "2.4 GHz", Signal: -88, Security: "WPA Personal", PMF: model.PMFNone},
	}
	got := byBSSID(res.APs)
	for bssid, w := range want {
		w.BSSID = bssid
		if got[bssid] != w {
			t.Errorf("%s:\n got %+v\nwant %+v", bssid, got[bssid], w)
		}
	}
}

// Without root iw can't scan, so the last scan is read instead, with a note.
func TestLinuxFallsBackToDump(t *testing.T) {
	r := &fakeRunner{
		out: map[string]string{
			"iw dev":                 read(t, "iw-dev.txt"),
			"iw dev wlan0 scan dump": read(t, "iw-scan.txt"),
		},
		errs: map[string]error{"iw dev wlan0 scan": errors.New("command failed: Operation not permitted (-1)")},
	}
	res, err := scanOn(context.Background(), r, "linux")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.APs) != 9 || !strings.Contains(res.Note, "root") {
		t.Errorf("got %d APs, note %q", len(res.APs), res.Note)
	}
}

func TestLinuxErrors(t *testing.T) {
	boom := errors.New("boom")
	cases := []struct {
		name string
		r    *fakeRunner
		want error
	}{
		{"no iw", &fakeRunner{errs: map[string]error{"iw dev": boom}}, boom},
		{"no interface", &fakeRunner{out: map[string]string{"iw dev": "phy#0\n"}}, ErrNoInterface},
		{"dump fails too", &fakeRunner{
			out:  map[string]string{"iw dev": read(t, "iw-dev.txt")},
			errs: map[string]error{"iw dev wlan0 scan": boom, "iw dev wlan0 scan dump": boom},
		}, boom},
	}
	for _, tc := range cases {
		if _, err := scanOn(context.Background(), tc.r, "linux"); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestLinuxStopped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := &fakeRunner{
		out:  map[string]string{"iw dev": read(t, "iw-dev.txt")},
		errs: map[string]error{"iw dev wlan0 scan": context.Canceled},
	}
	if _, err := scanOn(ctx, r, "linux"); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want canceled", err)
	}
}

func TestMac(t *testing.T) {
	r := &fakeRunner{out: map[string]string{"system_profiler SPAirPortDataType -json": read(t, "sp.json")}}
	res, err := scanOn(context.Background(), r, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	if res.Connected != "Home" || res.Note != "" {
		t.Errorf("connected %q note %q", res.Connected, res.Note)
	}
	want := []model.AccessPoint{
		{SSID: "Home", Channel: 161, Band: "5 GHz", Signal: -46, Security: "WPA2 Personal", PMF: model.PMFNone, Connected: true},
		{SSID: "Neighbour", Channel: 4, Band: "2.4 GHz", Security: "WPA/WPA2 Personal", PMF: model.PMFNone},
		{SSID: "Office", Channel: 36, Band: "5 GHz", Security: "WPA2/WPA3 Personal", PMF: model.PMFOptional},
		{SSID: "Lab", Channel: 149, Band: "5 GHz", Security: "WPA3 Personal", PMF: model.PMFRequired},
		{SSID: "Cafe", Channel: 1, Band: "2.4 GHz", Security: "Open", PMF: model.PMFNone},
		{SSID: "Old", Channel: 6, Band: "2.4 GHz", Security: "WEP", PMF: model.PMFNone},
		{SSID: "Corp", Channel: 44, Band: "5 GHz", Security: "WPA2 Enterprise", PMF: model.PMFNone},
		{SSID: "Guest", Channel: 11, Band: "2.4 GHz", Security: "Enhanced Open", PMF: model.PMFRequired},
		{SSID: "Ancient", Channel: 3, Band: "2.4 GHz", Security: "WPA Personal", PMF: model.PMFNone},
		{SSID: "Odd", Channel: 7, Band: "2.4 GHz", Security: "Unknown (something_new)", PMF: model.PMFUnknown},
	}
	if len(res.APs) != len(want) {
		t.Fatalf("got %d access points, want %d", len(res.APs), len(want))
	}
	for i, w := range want {
		w.Inferred = true
		if res.APs[i] != w {
			t.Errorf("%d:\n got %+v\nwant %+v", i, res.APs[i], w)
		}
	}
}

func TestMacRedacted(t *testing.T) {
	out := strings.ReplaceAll(read(t, "sp.json"), `"_name" : "Home"`, `"_name" : "<redacted>"`)
	r := &fakeRunner{out: map[string]string{"system_profiler SPAirPortDataType -json": out}}
	res, err := scanOn(context.Background(), r, "darwin")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Note, "macOS hides network names") {
		t.Errorf("note %q", res.Note)
	}
}

func TestMacErrors(t *testing.T) {
	cmd := "system_profiler SPAirPortDataType -json"
	cases := []struct {
		name string
		r    *fakeRunner
	}{
		{"fails", &fakeRunner{errs: map[string]error{cmd: errors.New("boom")}}},
		{"bad json", &fakeRunner{out: map[string]string{cmd: "{"}}},
		{"no wifi", &fakeRunner{out: map[string]string{cmd: `{"SPAirPortDataType":[{"spairport_airport_interfaces":[]}]}`}}},
	}
	for _, tc := range cases {
		if _, err := scanOn(context.Background(), tc.r, "darwin"); err == nil {
			t.Errorf("%s: no error", tc.name)
		}
	}
}

func TestUnsupported(t *testing.T) {
	if _, err := scanOn(context.Background(), &fakeRunner{}, "windows"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("got %v", err)
	}
}

func TestBand(t *testing.T) {
	for mhz, want := range map[int]string{2412: "2.4 GHz", 5180: "5 GHz", 5955: "6 GHz", 900: ""} {
		if got := band(mhz); got != want {
			t.Errorf("band(%d) = %q, want %q", mhz, got, want)
		}
	}
	for _, tc := range []struct {
		ch   string
		n    int
		want string
	}{{"6 (2GHz, 20MHz)", 6, "2.4 GHz"}, {"161 (5GHz, 80MHz)", 161, "5 GHz"}, {"37 (6GHz, 160MHz)", 37, "6 GHz"}, {"11", 11, "2.4 GHz"}, {"44", 44, "5 GHz"}, {"", 0, ""}} {
		if got := macBand(tc.ch, tc.n); got != tc.want {
			t.Errorf("macBand(%q) = %q, want %q", tc.ch, got, tc.want)
		}
	}
}

func TestChannel(t *testing.T) {
	for mhz, want := range map[int]int{2412: 1, 2437: 6, 2484: 14, 5180: 36, 5825: 165, 5955: 1, 6115: 33, 900: 0} {
		if got := channel(mhz); got != want {
			t.Errorf("channel(%d) = %d, want %d", mhz, got, want)
		}
	}
}

// The real runner runs commands and reports their stderr when they fail.
func TestExecRunner(t *testing.T) {
	out, err := ExecRunner{}.Run(context.Background(), "sh", "-c", "echo hi")
	if err != nil || strings.TrimSpace(string(out)) != "hi" {
		t.Fatalf("got %q, %v", out, err)
	}
	_, err = ExecRunner{}.Run(context.Background(), "sh", "-c", "echo nope >&2; exit 3")
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("got %v, want stderr in the error", err)
	}
	_, err = ExecRunner{}.Run(context.Background(), "sh", "-c", "exit 3")
	if err == nil {
		t.Error("no error")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (ExecRunner{}).Run(ctx, "sh", "-c", "sleep 5"); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want canceled", err)
	}
}

func TestDeauthAndKey(t *testing.T) {
	for pmf, want := range map[model.PMF]string{model.PMFRequired: "protected", model.PMFOptional: "possible for older clients", model.PMFNone: "possible", model.PMFUnknown: "unknown"} {
		if got := (model.AccessPoint{PMF: pmf}).Deauth(); got != want {
			t.Errorf("%s: %q", pmf, got)
		}
	}
	if k := (model.AccessPoint{SSID: "Home"}).Key(); k != "ssid:Home" {
		t.Errorf("key %q", k)
	}
	if k := (model.AccessPoint{SSID: "Home", Band: "5 GHz"}).Key(); k != "ssid:Home (5 GHz)" {
		t.Errorf("key %q", k)
	}
	if k := (model.AccessPoint{SSID: "Home", BSSID: "02:00:00:00:00:01"}).Key(); k != "02:00:00:00:00:01" {
		t.Errorf("key %q", k)
	}
}

// Scan uses this computer's system, a failing runner fails it on any of them.
func TestScanOnThisSystem(t *testing.T) {
	if _, err := Scan(context.Background(), &fakeRunner{}); err == nil {
		t.Error("no error from a runner that knows no commands")
	}
}
