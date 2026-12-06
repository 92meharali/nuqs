// Tests that web tests are validated, run after the checks and end the scan's events.

package tools

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"sync"
	"testing"

	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/webscan"
)

const webXML = `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="23"><state state="open"/><service name="telnet" method="probed"/></port>
<port protocol="tcp" portid="18080"><state state="open"/><service name="http" method="probed"/></port></ports></host></nmaprun>`

// fakeWeb pretends Nuclei is installed and prints out.
type fakeWeb struct {
	mu    sync.Mutex
	out   string
	calls []string
}

func (f *fakeWeb) LookPath(name string) (string, error) {
	if name == "nuclei" {
		return "/usr/bin/nuclei", nil
	}
	return "", exec.ErrNotFound
}

func (f *fakeWeb) Run(_ context.Context, name string, _ []string, _ io.Reader, stdout io.Writer) error {
	f.mu.Lock()
	f.calls = append(f.calls, name)
	f.mu.Unlock()
	_, err := io.WriteString(stdout, f.out)
	return err
}

var _ webscan.Runner = (*fakeWeb)(nil)

func TestValidateWeb(t *testing.T) {
	svc := newTestService(&fakeRunner{})
	for _, req := range []ScanRequest{
		{Target: "127.0.0.1", Web: true},
		{Target: "127.0.0.1", WebFuzz: true},
		{Target: "127.0.0.1", WebZAP: true},
	} {
		v, err := svc.ValidateScan(req)
		if err != nil || !v.Web || v.WebFuzz != req.WebFuzz || v.WebZAP != req.WebZAP {
			t.Errorf("%+v: %+v %v", req, v, err)
		}
	}
	_, err := svc.ValidateScan(ScanRequest{Target: "127.0.0.1", Web: true, PingOnly: true})
	var ve *ValidationError
	if !errors.As(err, &ve) || !strings.Contains(ve.Message, "Web tests need open ports") {
		t.Errorf("web with ping only: %v", err)
	}
	_, err = svc.ValidateScan(ScanRequest{WiFi: true, SSIDs: "Home", WebZAP: true})
	if !errors.As(err, &ve) || !strings.Contains(ve.Message, "web test settings") {
		t.Errorf("web with Wi-Fi: %v", err)
	}
}

func TestRunWebTests(t *testing.T) {
	svc := newTestService(&fakeRunner{xml: []byte(webXML)})
	web := &fakeWeb{out: `{"template-id":"git-config","info":{"name":"Git Configuration - Detect","severity":"medium"},"matched-at":"http://127.0.0.1:18080/.git/config"}` + "\n"}
	svc.WebRunner = web
	var mu sync.Mutex
	var kinds []engine.EventKind
	var doneCount int
	rep, err := svc.RunScan(context.Background(), ScanRequest{Target: "127.0.0.1", Web: true}, func(ev engine.Event) {
		mu.Lock()
		defer mu.Unlock()
		kinds = append(kinds, ev.Kind)
		if ev.Kind == engine.ScanDone {
			doneCount = ev.Count
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 2 || doneCount != 2 {
		t.Errorf("telnet and the web finding, ScanDone counts both: %+v, done count %d", rep.Findings, doneCount)
	}
	n := len(kinds)
	if n < 2 || kinds[n-2] != engine.WebTests || kinds[n-1] != engine.ScanDone {
		t.Errorf("web tests then one ScanDone at the end: %v", kinds)
	}
	dones := 0
	for _, k := range kinds {
		if k == engine.ScanDone {
			dones++
		}
	}
	if dones != 1 {
		t.Errorf("ScanDone %d times: %v", dones, kinds)
	}
	if rep.Finished.Before(rep.Started) {
		t.Errorf("finished %v before started %v", rep.Finished, rep.Started)
	}

	// Without web tests nothing runs.
	web.calls = nil
	if _, err := svc.RunScan(context.Background(), ScanRequest{Target: "127.0.0.1"}, nil); err != nil || len(web.calls) != 0 {
		t.Errorf("no --web, no tools: %v %v", err, web.calls)
	}
	// Without OnEvent it still runs.
	rep, err = svc.RunScan(context.Background(), ScanRequest{Target: "127.0.0.1", Web: true}, nil)
	if err != nil || len(rep.Findings) != 2 {
		t.Errorf("no events: %+v %v", rep, err)
	}
}

func TestStartWebKind(t *testing.T) {
	m := &Scans{Service: newTestService(&fakeRunner{xml: []byte(webXML)})}
	m.Service.WebRunner = &fakeWeb{}
	if _, err := m.Start(NewScan{Kind: "web", Settings: ScanRequest{Target: "127.0.0.1"}}); err == nil || !strings.Contains(err.Error(), "needs web set") {
		t.Errorf("web kind without web: %v", err)
	}
	s, err := m.Start(NewScan{Kind: "web", Settings: ScanRequest{Target: "127.0.0.1", Web: true}})
	if err != nil {
		t.Fatal(err)
	}
	done := waitFor(t, m, s.ID, finished)
	if done.Status != ScanCompleted || done.KindName() != "Web app scan" || !done.Settings.Web {
		t.Errorf("web scan: %+v", done)
	}
}
