// Tests "nuqs scan --web" and the Nuclei template update with fake web tools.

package cli

import (
	"context"
	"encoding/json"
	"io"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/webscan"
)

// fakeWeb pretends the tools in out are installed and prints their output.
type fakeWeb struct {
	out   map[string]string
	err   error
	calls [][]string // tool name and its arguments
}

func (f *fakeWeb) LookPath(name string) (string, error) {
	if _, ok := f.out[name]; ok {
		return "/usr/local/bin/" + name, nil
	}
	return "", exec.ErrNotFound
}

func (f *fakeWeb) Run(_ context.Context, name string, args []string, _ io.Reader, stdout io.Writer) error {
	f.calls = append(f.calls, append([]string{name}, args...))
	_, _ = io.WriteString(stdout, f.out[name])
	return f.err
}

const gitConfig = `{"template-id":"git-config","info":{"name":"Git Configuration - Detect","severity":"medium","remediation":"Block the .git folder."},"matched-at":"http://192.168.1.1/.git/config"}` + "\n"

func TestScanWeb(t *testing.T) {
	app, out, errOut := newApp(t, &fakeRunner{})
	web := &fakeWeb{out: map[string]string{"nuclei": gitConfig}}
	app.WebRunner = web
	if code := app.Run(context.Background(), []string{"scan", "--web", "--json", "192.168.1.1"}); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var rep engine.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, f := range rep.Findings {
		ids = append(ids, f.CheckID)
	}
	if !slices.Contains(ids, "nuclei-git-config") || !slices.Contains(ids, "telnet-open") {
		t.Errorf("findings: %v", ids)
	}
	progress := errOut.String()
	web1, done := strings.Index(progress, "Testing 2 web servers with Nuclei..."), strings.Index(progress, "Done at")
	if web1 < 0 || done < web1 {
		t.Errorf("the web step should come before Done:\n%s", progress)
	}
	if len(web.calls) != 1 || web.calls[0][0] != "nuclei" {
		t.Errorf("calls: %v", web.calls)
	}

	st, err := store.Open(app.dataDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	runs, err := st.Runs(1)
	if err != nil || len(runs) != 1 {
		t.Fatalf("runs: %+v %v", runs, err)
	}
	run, err := st.Run(runs[0].ID)
	if err != nil || !strings.Contains(run.Settings, `"web":true`) {
		t.Errorf("saved settings should say --web: %q %v", run.Settings, err)
	}
}

func TestScanWebFuzzAndZAPTurnOnWeb(t *testing.T) {
	app, _, errOut := newApp(t, &fakeRunner{})
	web := &fakeWeb{out: map[string]string{"nuclei": "", "katana": "", "docker": `{"site":[]}`}}
	app.WebRunner = web
	if code := app.Run(context.Background(), []string{"scan", "--web-fuzz", "--web-zap", "192.168.1.1"}); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var tools []string
	for _, c := range web.calls {
		tools = append(tools, c[0])
	}
	if !slices.Equal(tools, []string{"nuclei", "katana", "docker"}) {
		t.Errorf("tools run: %v", tools)
	}
	for _, want := range []string{"Crawling the web servers with Katana...", "Scanning 2 web servers with ZAP, this takes a while..."} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("progress misses %q:\n%s", want, errOut)
		}
	}
}

func TestScanWebNucleiMissing(t *testing.T) {
	app, out, errOut := newApp(t, &fakeRunner{})
	if code := app.Run(context.Background(), []string{"scan", "--web", "192.168.1.1"}); code != ExitOK {
		t.Fatalf("a missing tool isn't a failed scan, exit %d: %s", code, errOut)
	}
	if !strings.Contains(out.String(), "Nuclei isn't installed") {
		t.Errorf("the report should say Nuclei is missing:\n%s", out)
	}
}

func TestScanWebUsage(t *testing.T) {
	for _, args := range [][]string{
		{"scan", "--web", "--ping-only", "192.168.1.1"},
		{"scan", "--web-zap", "--wifi"},
	} {
		app, _, errOut := newApp(t, &fakeRunner{})
		if code := app.Run(context.Background(), args); code != ExitUsage {
			t.Errorf("%v: exit %d, want usage: %s", args, code, errOut)
		}
		if !strings.Contains(errOut.String(), "--web") {
			t.Errorf("%v should explain the --web problem: %s", args, errOut)
		}
	}
}

func TestUpdateTemplates(t *testing.T) {
	app, out, errOut := newApp(t, &fakeRunner{})
	app.updateTemplates(context.Background()) // not installed: says nothing
	if out.Len() != 0 || errOut.Len() != 0 {
		t.Errorf("no nuclei, no output: %q %q", out, errOut)
	}
	web := &fakeWeb{out: map[string]string{"nuclei": ""}}
	app.WebRunner = web
	app.updateTemplates(context.Background())
	if !strings.Contains(out.String(), "Nuclei's templates updated.") || len(web.calls) != 1 || !slices.Contains(web.calls[0], "-update-templates") {
		t.Errorf("update: %q %v", out, web.calls)
	}
	web.err = context.DeadlineExceeded
	app.updateTemplates(context.Background())
	if !strings.Contains(errOut.String(), "warning: couldn't update Nuclei's templates") {
		t.Errorf("a failed update is a warning: %q", errOut)
	}
}

var _ webscan.Runner = (*fakeWeb)(nil)
