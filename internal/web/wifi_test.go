// Tests the Wi-Fi scan pages: the card, its form and the networks table.

package web

import (
	"context"
	"strings"
	"testing"
	"time"

	wifichecks "github.com/nuqs-org/nuqs/checks/wifi"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/tools"
	"github.com/nuqs-org/nuqs/internal/wifi"
)

func TestWiFiScanPages(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	h.Service.WiFiChecks = wifichecks.All
	h.Service.WiFiScan = func(context.Context) (wifi.Result, error) {
		return wifi.Result{Connected: "Home", APs: []model.AccessPoint{
			{SSID: "Home", BSSID: "02:00:00:00:00:01", Channel: 36, Band: "5 GHz", Security: "WPA2 Personal", PMF: model.PMFNone, Connected: true},
			{SSID: "Neighbour", BSSID: "02:00:00:00:00:03", Security: "Open", PMF: model.PMFNone},
		}}, nil
	}

	_, body := get(t, h, "/scans/new")
	mustContain(t, "gallery", body, `href="/scans/new/wifi"`, "Wi-Fi networks")
	if strings.Index(body, "/scans/new/wifi") > strings.Index(body, "Vulnerabilities") {
		t.Error("the Wi-Fi card should be under Discovery")
	}
	_, body = get(t, h, "/scans/new/wifi")
	mustContain(t, "wifi form", body, `id="scanForm"`, `data-kind="wifi"`, `data-section="basic"`, `id="name"`, `id="ssids"`, "Sends nothing")
	for _, s := range []string{`id="target"`, `data-section="discovery"`, `id="advanced"`, "What it checks"} {
		if strings.Contains(body, s) {
			t.Errorf("the Wi-Fi form has %s", s)
		}
	}

	s, err := h.Scans.Start(tools.NewScan{Kind: "wifi", Settings: tools.ScanRequest{WiFi: true}})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500 && s.Status == tools.ScanRunning; i++ {
		time.Sleep(10 * time.Millisecond)
		s, _ = h.Scans.Get(s.ID)
	}
	_, body = get(t, h, "/scans/"+s.ID)
	mustContain(t, "wifi scan", body, "Wi-Fi scan", "02:00:00:00:00:01", "5 GHz", "WPA2 Personal", "possible", "connected",
		"wifi-no-pmf", "Read from the beacons", "<dt>Networks</dt><dd>Home</dd>", `class="deauth none"`, "Deauth possible", "This computer is connected")
	if strings.Contains(body, "Neighbour") || strings.Contains(body, "Ports") {
		t.Errorf("the page shows a network out of scope or host settings")
	}
	_, body = get(t, h, "/scans/"+s.ID+"/vulns/wifi-no-pmf")
	mustContain(t, "finding page", body, "Found on", `<span class="mono">02:00:00:00:00:01</span>`)
	if strings.Contains(body, "/hosts/02:00") {
		t.Error("a Wi-Fi finding shouldn't link to a host page")
	}
}
