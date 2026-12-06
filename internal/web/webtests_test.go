// Tests the web app scan type, its Web apps settings and how a scan with web tests is described.

package web

import (
	"context"
	"io"
	"os/exec"
	"strings"
	"testing"

	"github.com/nuqs-org/nuqs/internal/tools"
)

// onlyNuclei pretends Nuclei is installed and Katana and Docker aren't.
type onlyNuclei struct{}

func (onlyNuclei) LookPath(name string) (string, error) {
	if name == "nuclei" {
		return "/usr/bin/nuclei", nil
	}
	return "", exec.ErrNotFound
}

func (onlyNuclei) Run(context.Context, string, []string, io.Reader, io.Writer) error { return nil }

func TestWebAppScanType(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	h.Service.WebRunner = onlyNuclei{}

	_, body := get(t, h, "/scans/new")
	mustContain(t, "gallery", body, `href="/scans/new/web"`, "Web app scan")

	_, body = get(t, h, "/scans/new/web")
	mustContain(t, "web settings", body, "New web app scan", `data-kind="web"`, `data-section="web"`,
		`id="webTests" checked disabled`, "Always on for a web app scan.", `id="webFuzz"`, `id="webZAP"`,
		`value="web" selected`, "Katana isn", "crawls the sites for fuzzing", "Install Docker")
	if strings.Contains(body, "Nuclei isn") {
		t.Error("Nuclei is installed, no hint for it")
	}

	_, body = get(t, h, "/scans/new/full")
	mustContain(t, "full settings", body, `data-section="web"`, `id="webTests">`)
	if strings.Contains(body, `id="webTests" checked`) {
		t.Error("a full scan leaves the web tests off")
	}
	for _, kind := range []string{"discover", "wifi"} {
		if _, body := get(t, h, "/scans/new/"+kind); strings.Contains(body, `id="webTests"`) {
			t.Errorf("%s has no web tests", kind)
		}
	}
}

func TestScanDetailsWebTests(t *testing.T) {
	cases := []struct {
		settings tools.ScanRequest
		want     string
	}{
		{tools.ScanRequest{Web: true}, "Nuclei"},
		{tools.ScanRequest{WebFuzz: true}, "Nuclei, crawl and fuzz"},
		{tools.ScanRequest{Web: true, WebFuzz: true, WebZAP: true}, "Nuclei, crawl and fuzz, OWASP ZAP"},
	}
	for _, c := range cases {
		got := ""
		for _, d := range scanDetails(tools.Scan{Kind: "web", Settings: c.settings}) {
			if d.Label == "Web tests" {
				got = d.Value
			}
		}
		if got != c.want {
			t.Errorf("%+v: web tests %q, want %q", c.settings, got, c.want)
		}
	}
	for _, d := range scanDetails(tools.Scan{Kind: "full"}) {
		if d.Label == "Web tests" {
			t.Error("no web tests, no row")
		}
	}
}

func TestWebAppScanAllowedDomainHint(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	h.Service.AllowedHosts = []string{"cms.itu.edu.pk"}

	_, body := get(t, h, "/scans/new/web")
	mustContain(t, "domain scope hint", body, "You can scan this computer (127.0.0.1) and cms.itu.edu.pk.", `placeholder="cms.itu.edu.pk"`)
}
