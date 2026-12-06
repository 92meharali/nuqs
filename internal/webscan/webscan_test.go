// Tests picking web targets, reading each tool's output and the full run with fake tools.

package webscan

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
)

// call is one run of a fake tool.
type call struct {
	name  string
	args  []string
	stdin string
}

// fakeRunner pretends the tools in out are installed and prints their output.
type fakeRunner struct {
	mu    sync.Mutex
	out   map[string]string // what each tool prints, by name, "nuclei-dast" for the fuzzing run
	errs  map[string]error  // what each tool fails with
	calls []call
}

func (f *fakeRunner) LookPath(name string) (string, error) {
	if _, ok := f.out[name]; ok {
		return "/usr/bin/" + name, nil
	}
	return "", exec.ErrNotFound
}

func (f *fakeRunner) Run(_ context.Context, name string, args []string, stdin io.Reader, stdout io.Writer) error {
	in, _ := io.ReadAll(stdin)
	f.mu.Lock()
	f.calls = append(f.calls, call{name, args, string(in)})
	f.mu.Unlock()
	k := name
	if slices.Contains(args, "-dast") {
		k = "nuclei-dast"
	}
	_, _ = io.WriteString(stdout, f.out[k])
	return f.errs[k]
}

func (f *fakeRunner) call(t *testing.T, name string, dast bool) call {
	t.Helper()
	for _, c := range f.calls {
		if c.name == name && slices.Contains(c.args, "-dast") == dast {
			return c
		}
	}
	t.Fatalf("%s (dast %v) never ran, calls: %+v", name, dast, f.calls)
	return call{}
}

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func web(port int, name, tunnel string) model.Service {
	return model.Service{Port: port, Protocol: "tcp", Name: name, Tunnel: tunnel}
}

func TestTargets(t *testing.T) {
	hosts := []model.Host{
		{Address: "127.0.0.1", Services: []model.Service{
			web(18080, "http", ""),
			web(18443, "http", "ssl"),
			web(22, "ssh", ""),
			{Port: 80, Protocol: "udp", Name: "http"},
			web(593, "http-rpc-epmap", ""),
			web(8443, "https-alt", ""),
		}},
		{Address: "93.184.215.14", Hostnames: []string{"cdn.example.net", "Shop.Example.com"}, Services: []model.Service{
			web(443, "https", ""),
			web(80, "HTTP", ""),
		}},
		{Address: "fd00::1", Services: []model.Service{web(80, "http", ""), web(8080, "http-proxy", "")}},
	}
	got := Targets(hosts, []string{"127.0.0.1", "shop.example.com"})
	want := []Target{
		{"http://127.0.0.1:18080", "127.0.0.1", 18080},
		{"https://127.0.0.1:18443", "127.0.0.1", 18443},
		{"https://127.0.0.1:8443", "127.0.0.1", 8443},
		{"https://Shop.Example.com", "93.184.215.14", 443},
		{"http://Shop.Example.com", "93.184.215.14", 80},
		{"http://[fd00::1]", "fd00::1", 80},
		{"http://[fd00::1]:8080", "fd00::1", 8080},
	}
	if !slices.Equal(got, want) {
		t.Errorf("Targets:\n got %+v\nwant %+v", got, want)
	}
	// Without the typed name it uses the address, and the same URL is listed once.
	dup := []model.Host{{Address: "10.0.0.5", Hostnames: []string{"box"}, Services: []model.Service{web(80, "http", ""), web(80, "http", "")}}}
	if got := Targets(dup, []string{"10.0.0.0/24"}); len(got) != 1 || got[0].URL != "http://10.0.0.5" {
		t.Errorf("address fallback and dedupe: %+v", got)
	}
}

func TestKey(t *testing.T) {
	cases := map[string]string{
		"http://127.0.0.1:18080/x":  "127.0.0.1:18080",
		"https://Shop.Example.com/": "shop.example.com:443",
		"http://example.com":        "example.com:80",
		"http://[fd00::1]:8080/a?b": "fd00::1:8080",
	}
	for in, want := range cases {
		if got, ok := key(in); !ok || got != want {
			t.Errorf("key(%q) = %q, %v, want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "127.0.0.1", "ftp://example.com/", "://x"} {
		if got, ok := key(bad); ok {
			t.Errorf("key(%q) = %q, want no key", bad, got)
		}
	}
}

func TestNucleiArgs(t *testing.T) {
	safe := strings.Join(nucleiArgs(false), " ")
	for _, want := range []string{"-jsonl", "-ni", "-duc", "-etags dos,intrusive,fuzz,tech", "-eid http-missing-security-headers", "-rl 50"} {
		if !strings.Contains(safe, want) {
			t.Errorf("safe args %q miss %q", safe, want)
		}
	}
	if strings.Contains(safe, "-dast") {
		t.Error("the safe run must not fuzz")
	}
	dast := strings.Join(nucleiArgs(true), " ")
	if !strings.Contains(dast, "-dast") || !strings.Contains(dast, "-ni") || strings.Contains(dast, "-etags") {
		t.Errorf("dast args: %q", dast)
	}
}

func targets() []Target {
	return []Target{
		{"http://127.0.0.1:18080", "127.0.0.1", 18080},
		{"https://shop.example.com", "93.184.215.14", 443},
	}
}

func TestParseNuclei(t *testing.T) {
	got := parseNuclei(strings.NewReader(read(t, "nuclei.jsonl")), targets())
	ids := make([]string, 0, len(got))
	for _, f := range got {
		ids = append(ids, f.CheckID)
	}
	want := []string{"nuclei-git-config", "nuclei-cve-2021-41773", "nuclei-weird-sev", "nuclei-tcp-only"}
	if !slices.Equal(ids, want) {
		t.Fatalf("check IDs = %v, want %v", ids, want)
	}

	git := got[0]
	if git.ID != "nuclei-git-config|127.0.0.1|18080/tcp" || git.Severity != model.Medium || git.Confidence != model.Confirmed || git.Host != "127.0.0.1" || git.Port != 18080 || git.Protocol != "tcp" {
		t.Errorf("git finding: %+v", git.Finding)
	}
	if git.Title != "Git Configuration - Detect" || git.Fix != "Block access to the .git folder on the web server." {
		t.Errorf("git title or fix: %+v", git.Finding)
	}
	for _, want := range []string{"Nuclei matched it at http://127.0.0.1:18080/.git/config, http://127.0.0.1:18080/app/.git/config.", "Found: [core].", "(Nuclei template git-config)"} {
		if !strings.Contains(git.Evidence, want) {
			t.Errorf("git evidence %q misses %q", git.Evidence, want)
		}
	}

	cve := got[1]
	if cve.Host != "93.184.215.14" || cve.Port != 443 || cve.Severity != model.Critical || !slices.Equal(cve.CVEs, []string{"CVE-2021-41773"}) {
		t.Errorf("CVE finding: %+v %v", cve.Finding, cve.CVEs)
	}
	if !strings.Contains(cve.Fix, "More about it: https://nvd.nist.gov/vuln/detail/CVE-2021-41773") {
		t.Errorf("fix should link the first real reference: %q", cve.Fix)
	}
	if got[2].Severity != model.Info {
		t.Errorf("unknown severity should be info, got %s", got[2].Severity)
	}
	if got[3].Evidence != "Nuclei matched it. (Nuclei template tcp-only)" {
		t.Errorf("host and port match: %q", got[3].Evidence)
	}
}

func TestParseNucleiCapsURLs(t *testing.T) {
	var b strings.Builder
	for _, p := range []string{"a", "b", "c", "d", "e", "f", "g", "a"} {
		b.WriteString(`{"template-id":"x","info":{"name":"X","severity":"low"},"matched-at":"http://127.0.0.1:18080/` + p + `"}` + "\n")
	}
	got := parseNuclei(strings.NewReader(b.String()), targets())
	if len(got) != 1 || !strings.Contains(got[0].Evidence, "/e and 2 more.") || strings.Contains(got[0].Evidence, "/f") {
		t.Errorf("grouped evidence: %+v", got)
	}
}

func TestStrList(t *testing.T) {
	for in, want := range map[string][]string{`"a"`: {"a"}, `["a","b"]`: {"a", "b"}, `null`: nil, `""`: nil} {
		var l strList
		if err := l.UnmarshalJSON([]byte(in)); err != nil || !slices.Equal(l, want) {
			t.Errorf("%s: %v %v", in, l, err)
		}
	}
	var l strList
	if err := l.UnmarshalJSON([]byte(`{}`)); err == nil {
		t.Error("an object isn't a list")
	}
}

func TestFuzzable(t *testing.T) {
	got := fuzzable(strings.NewReader(read(t, "katana.txt")), targets())
	want := []string{
		"http://127.0.0.1:18080/search?q=shoes",
		"http://127.0.0.1:18080/item?id=7&color=red",
		"https://shop.example.com/cart?add=1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("fuzzable:\n got %v\nwant %v", got, want)
	}
}

func TestZAPPlan(t *testing.T) {
	plan := zapPlan([]Target{{URL: "http://host.docker.internal:18080"}, {URL: "https://it's.example.com"}})
	for _, want := range []string{
		"        - 'http://host.docker.internal:18080'\n",
		`        - '\Qhttp://host.docker.internal:18080\E([/?#].*)?'` + "\n",
		"        - 'https://it''s.example.com'\n",
		"  - type: spider\n",
		"  - type: passiveScan-wait\n",
		"  - type: activeScan\n    parameters:\n      maxScanDurationInMins: 30\n",
		"      template: traditional-json\n      reportDir: /home/zap\n      reportFile: zap-report\n",
	} {
		if !strings.Contains(plan, want) {
			t.Errorf("plan misses %q:\n%s", want, plan)
		}
	}
}

func TestViaDockerHost(t *testing.T) {
	cases := map[string]string{
		"http://127.0.0.1:18080":   "http://host.docker.internal:18080",
		"http://localhost":         "http://host.docker.internal",
		"https://[::1]:8443":       "https://host.docker.internal:8443",
		"https://shop.example.com": "https://shop.example.com",
		"http://10.0.0.5:8080":     "http://10.0.0.5:8080",
	}
	for in, want := range cases {
		if got := viaDockerHost(in); got != want {
			t.Errorf("viaDockerHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseZAP(t *testing.T) {
	seen := []Target{{"http://host.docker.internal:18080", "127.0.0.1", 18080}}
	got, err := parseZAP(strings.NewReader(read(t, "zap-report.json")), seen)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 findings (false positive and out of scope dropped), got %+v", got)
	}
	xss, csp := got[0], got[1]
	if xss.ID != "zap-40012|127.0.0.1|18080/tcp" || xss.Severity != model.High || xss.Confidence != model.Inferred || xss.Title != "Cross Site Scripting (Reflected)" {
		t.Errorf("xss: %+v", xss.Finding)
	}
	if !strings.Contains(xss.Evidence, "ZAP found it at http://host.docker.internal:18080/search?q=%3Cscript%3E (q), POST http://host.docker.internal:18080/feedback (comment).") ||
		!strings.Contains(xss.Evidence, "into a user's browser instance.") {
		t.Errorf("xss evidence: %q", xss.Evidence)
	}
	if xss.Fix != "Encode all output. Validate all input." {
		t.Errorf("xss fix: %q", xss.Fix)
	}
	if csp.CheckID != "zap-10038-1" || csp.Severity != model.Medium || csp.Confidence != model.Confirmed || csp.Fix == "" {
		t.Errorf("csp: %+v", csp.Finding)
	}

	for _, bad := range []string{"", "  ", "not json"} {
		if _, err := parseZAP(strings.NewReader(bad), seen); err == nil {
			t.Errorf("%q should be an error", bad)
		}
	}
}

func TestZAPSeverity(t *testing.T) {
	for code, want := range map[string]model.Severity{"3": model.High, "2": model.Medium, "1": model.Low, "0": model.Info, "": model.Info} {
		if got := zapSeverity(code); got != want {
			t.Errorf("zapSeverity(%q) = %s, want %s", code, got, want)
		}
	}
}

var labHosts = []model.Host{{Address: "127.0.0.1", Services: []model.Service{web(18080, "http", ""), web(22, "ssh", "")}}}

func TestRunNucleiOnly(t *testing.T) {
	f := &fakeRunner{out: map[string]string{"nuclei": read(t, "nuclei.jsonl")}}
	var steps []string
	s := &Scanner{Runner: f, Progress: func(step string) { steps = append(steps, step) }}
	res := s.Run(context.Background(), labHosts, []string{"127.0.0.1"})
	if len(res.Errors) != 0 {
		t.Errorf("errors: %+v", res.Errors)
	}
	if len(res.Findings) != 3 { // the shop.example.com finding isn't a target here
		t.Errorf("findings: %+v", res.Findings)
	}
	if c := f.call(t, "nuclei", false); c.stdin != "http://127.0.0.1:18080\n" {
		t.Errorf("nuclei stdin: %q", c.stdin)
	}
	if len(f.calls) != 1 {
		t.Errorf("only Nuclei should run without Fuzz or ZAP: %+v", f.calls)
	}
	if !slices.Equal(steps, []string{"Testing 1 web server with Nuclei"}) {
		t.Errorf("steps: %v", steps)
	}
}

func TestRunNoWebServers(t *testing.T) {
	f := &fakeRunner{out: map[string]string{"nuclei": ""}}
	res := (&Scanner{Runner: f}).Run(context.Background(), []model.Host{{Address: "10.0.0.1", Services: []model.Service{web(22, "ssh", "")}}}, nil)
	if len(res.Errors) != 1 || res.Errors[0].CheckID != TestsCheck || len(f.calls) != 0 {
		t.Errorf("want one web-tests error and no runs: %+v %+v", res.Errors, f.calls)
	}
}

func TestRunMissingTools(t *testing.T) {
	f := &fakeRunner{out: map[string]string{}}
	res := (&Scanner{Runner: f, Options: Options{Fuzz: true, ZAP: true}, GOOS: "darwin"}).Run(context.Background(), labHosts, nil)
	var got []string
	for _, e := range res.Errors {
		got = append(got, e.CheckID+": "+e.Error)
	}
	want := []string{
		NucleiCheck + ": Nuclei isn't installed. Install it with: brew install nuclei",
		CrawlCheck + ": fuzzing needs Nuclei too, so it was skipped",
		ZAPCheck + ": Docker isn't installed, ZAP runs in it. Install Docker (or Colima on macOS) and start it.",
	}
	if !slices.Equal(got, want) {
		t.Errorf("errors:\n got %q\nwant %q", got, want)
	}
	if len(f.calls) != 0 {
		t.Errorf("nothing should run: %+v", f.calls)
	}
}

func TestInstallHint(t *testing.T) {
	if h := InstallHint("nuclei", "linux"); !strings.Contains(h, "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest") {
		t.Errorf("linux nuclei hint: %q", h)
	}
	if h := InstallHint("katana", "linux"); !strings.Contains(h, "go install github.com/projectdiscovery/katana/cmd/katana@latest") {
		t.Errorf("linux katana hint: %q", h)
	}
	if h := InstallHint("katana", "darwin"); !strings.Contains(h, "brew install katana") {
		t.Errorf("mac katana hint: %q", h)
	}
	if h := InstallHint("other", "linux"); h != "other isn't installed." {
		t.Errorf("other hint: %q", h)
	}
}

func TestRunFuzzAndZAP(t *testing.T) {
	f := &fakeRunner{out: map[string]string{
		"nuclei":      "",
		"katana":      read(t, "katana.txt"),
		"nuclei-dast": `{"template-id":"reflected-xss","info":{"name":"Reflected Cross-Site Scripting","severity":"medium"},"matched-at":"http://127.0.0.1:18080/search?q=%27%22%3E%3C","fuzzing_parameter":"q"}` + "\n",
		"docker":      read(t, "zap-report.json"),
	}}
	var steps []string
	s := &Scanner{Runner: f, Options: Options{Fuzz: true, ZAP: true}, GOOS: "darwin", Progress: func(step string) { steps = append(steps, step) }}
	res := s.Run(context.Background(), labHosts, nil)
	if len(res.Errors) != 0 {
		t.Fatalf("errors: %+v", res.Errors)
	}
	if c := f.call(t, "katana", false); c.stdin != "http://127.0.0.1:18080\n" || !slices.Contains(c.args, "fqdn") {
		t.Errorf("katana: %+v", c)
	}
	if c := f.call(t, "nuclei", true); c.stdin != "http://127.0.0.1:18080/search?q=shoes\nhttp://127.0.0.1:18080/item?id=7&color=red\n" {
		t.Errorf("only in-scope links with parameters get fuzzed, stdin: %q", c.stdin)
	}
	d := f.call(t, "docker", false)
	if !slices.Contains(d.args, "host.docker.internal:host-gateway") || slices.Contains(d.args, "host") || !slices.Contains(d.args, ZAPImage) {
		t.Errorf("docker args on macOS: %v", d.args)
	}
	if !strings.Contains(d.stdin, "'http://host.docker.internal:18080'") {
		t.Errorf("ZAP should get the loopback target through host.docker.internal:\n%s", d.stdin)
	}
	var ids []string
	for _, f := range res.Findings {
		ids = append(ids, f.CheckID)
	}
	if !slices.Equal(ids, []string{"nuclei-reflected-xss", "zap-40012", "zap-10038-1"}) {
		t.Errorf("findings: %v", ids)
	}
	if !strings.Contains(res.Findings[0].Evidence, "Fuzzed parameter: q.") {
		t.Errorf("dast evidence: %q", res.Findings[0].Evidence)
	}
	if res.Findings[1].Host != "127.0.0.1" || res.Findings[1].Port != 18080 {
		t.Errorf("ZAP findings go back on the real host: %+v", res.Findings[1].Finding)
	}
	want := []string{"Testing 1 web server with Nuclei", "Crawling the web servers with Katana", "Fuzzing 2 links with Nuclei", "Scanning 1 web server with ZAP, this takes a while"}
	if !slices.Equal(steps, want) {
		t.Errorf("steps:\n got %q\nwant %q", steps, want)
	}
}

func TestRunZAPOnLinuxUsesHostNetwork(t *testing.T) {
	report := strings.ReplaceAll(read(t, "zap-report.json"), "host.docker.internal", "127.0.0.1")
	f := &fakeRunner{out: map[string]string{"nuclei": "", "docker": report}}
	res := (&Scanner{Runner: f, Options: Options{ZAP: true}, GOOS: "linux"}).Run(context.Background(), labHosts, nil)
	d := f.call(t, "docker", false)
	if i := slices.Index(d.args, "--network"); i < 0 || d.args[i+1] != "host" || slices.Contains(d.args, "--add-host") {
		t.Errorf("docker args on Linux: %v", d.args)
	}
	if !strings.Contains(d.stdin, "'http://127.0.0.1:18080'") {
		t.Errorf("Linux keeps loopback URLs:\n%s", d.stdin)
	}
	if len(res.Findings) != 2 || len(res.Errors) != 0 {
		t.Errorf("findings %+v errors %+v", res.Findings, res.Errors)
	}
}

func TestRunToolErrors(t *testing.T) {
	boom := errors.New("nuclei failed: exit status 1: [FTL] could not run")
	f := &fakeRunner{
		out:  map[string]string{"nuclei": `{"template-id":"x","info":{"name":"X","severity":"low"},"matched-at":"http://127.0.0.1:18080/"}`, "katana": "", "docker": ""},
		errs: map[string]error{"nuclei": boom, "katana": errors.New("katana failed")},
	}
	res := (&Scanner{Runner: f, Options: Options{Fuzz: true, ZAP: true}}).Run(context.Background(), labHosts, nil)
	if len(res.Findings) != 1 {
		t.Errorf("what Nuclei printed before failing is kept: %+v", res.Findings)
	}
	var got []string
	for _, e := range res.Errors {
		got = append(got, e.CheckID+": "+e.Error)
	}
	want := []string{NucleiCheck + ": " + boom.Error(), CrawlCheck + ": katana failed", ZAPCheck + ": ZAP didn't write a report"}
	if !slices.Equal(got, want) {
		t.Errorf("errors:\n got %q\nwant %q", got, want)
	}
	for _, c := range f.calls {
		if slices.Contains(c.args, "-dast") {
			t.Error("nothing crawled, so nothing to fuzz")
		}
	}
}

func TestRunStopsWhenCancelled(t *testing.T) {
	f := &fakeRunner{out: map[string]string{"nuclei": "", "katana": "", "docker": ""}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	(&Scanner{Runner: f, Options: Options{Fuzz: true, ZAP: true}}).Run(ctx, labHosts, nil)
	if len(f.calls) != 1 {
		t.Errorf("after a stop only the first run may start: %+v", f.calls)
	}
}

func TestMerge(t *testing.T) {
	rep := &engine.Report{Findings: []model.Finding{
		{ID: "CVE-2021-41773|10.0.0.5|80/tcp", CheckID: "CVE-2021-41773", Severity: model.Critical, Confidence: model.Inferred, Host: "10.0.0.5", Port: 80, Evidence: "Apache 2.4.49."},
		{ID: "CVE-2021-41773|10.0.0.6|80/tcp", CheckID: "CVE-2021-41773", Severity: model.Critical, Confidence: model.Inferred, Host: "10.0.0.6", Port: 80},
	}}
	Merge(rep, Result{
		Findings: []Found{
			{Finding: model.Finding{ID: "nuclei-cve-2021-41773|10.0.0.5|80/tcp", CheckID: "nuclei-cve-2021-41773", Host: "10.0.0.5", Port: 80, Severity: model.Critical, Evidence: "Nuclei matched it."}, CVEs: []string{"CVE-2021-41773"}},
			{Finding: model.Finding{ID: "nuclei-git-config|10.0.0.5|80/tcp", CheckID: "nuclei-git-config", Host: "10.0.0.5", Port: 80, Severity: model.Medium}},
		},
		Errors: []engine.CheckError{{CheckID: ZAPCheck, Error: "x"}},
	})
	if len(rep.Findings) != 3 {
		t.Fatalf("the confirmed CVE merges, the other finding is added: %+v", rep.Findings)
	}
	for _, f := range rep.Findings {
		switch f.ID {
		case "CVE-2021-41773|10.0.0.5|80/tcp":
			if f.Confidence != model.Confirmed || f.Evidence != "Apache 2.4.49. Nuclei matched it." {
				t.Errorf("merged CVE: %+v", f)
			}
		case "CVE-2021-41773|10.0.0.6|80/tcp":
			if f.Confidence != model.Inferred {
				t.Errorf("another host's CVE stays inferred: %+v", f)
			}
		}
	}
	if len(rep.Errors) != 1 {
		t.Errorf("errors: %+v", rep.Errors)
	}
}

func TestCheckIDAndShort(t *testing.T) {
	cases := map[string]string{"git-config": "nuclei-git-config", "CVE-2021-41773": "nuclei-cve-2021-41773", "a__b  c-": "nuclei-a-b-c", "--x": "nuclei-x"}
	for in, want := range cases {
		if got := checkID("nuclei", in); got != want {
			t.Errorf("checkID(%q) = %q, want %q", in, got, want)
		}
	}
	if got := short("one two three four", 9); got != "one two..." {
		t.Errorf("short: %q", got)
	}
	if got := short("  spaced\n out  ", 50); got != "spaced out" {
		t.Errorf("short keeps short text: %q", got)
	}
	if got := short("abcdefghijklmnop", 5); got != "abcde..." {
		t.Errorf("short with no space: %q", got)
	}
}

func TestExecRunner(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	var r ExecRunner
	if _, err := r.LookPath("sh"); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := r.Run(context.Background(), sh, []string{"-c", "cat"}, strings.NewReader("hello"), &out); err != nil || out.String() != "hello" {
		t.Errorf("cat: %q %v", out.String(), err)
	}
	err = r.Run(context.Background(), sh, []string{"-c", "echo first >&2; head -c 2000 /dev/zero | tr '\\0' x >&2; echo why it failed >&2; exit 3"}, strings.NewReader(""), io.Discard)
	if err == nil || !strings.HasSuffix(err.Error(), "why it failed") || strings.Contains(err.Error(), "first") || len(err.Error()) > 600 {
		t.Errorf("error should end with the last stderr: %v", err)
	}
	if err := r.Run(context.Background(), sh, []string{"-c", "exit 4"}, strings.NewReader(""), io.Discard); err == nil || !strings.Contains(err.Error(), "exit status 4") {
		t.Errorf("silent failure: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := r.Run(ctx, sh, []string{"-c", "sleep 5"}, strings.NewReader(""), io.Discard); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}

type streamFakeRunner struct {
	fakeRunner
	stderr map[string][]string
}

func (f *streamFakeRunner) RunStream(ctx context.Context, name string, args []string, stdin io.Reader, stdout io.Writer, onLine func(string)) error {
	for _, line := range f.stderr[name] {
		if onLine != nil {
			onLine(line)
		}
	}
	return f.Run(ctx, name, args, stdin, stdout)
}

func TestStreamProgressLogsAndErrorHandling(t *testing.T) {
	r := &streamFakeRunner{
		fakeRunner: fakeRunner{
			out: map[string]string{
				"nuclei": "",
				"docker": `{"site":[]}`,
			},
			errs: map[string]error{
				"nuclei": errors.New("nuclei failed: exit status 1: [FTL] Could not run nuclei: no templates provided for scan"),
				"docker": context.Canceled,
			},
		},
		stderr: map[string][]string{
			"docker": {
				"Unable to find image 'zaproxy/zap-stable:latest' locally",
				"Job spider started",
				"Job activeScan started",
				"Active scan progress: 50%",
			},
		},
	}
	var steps []string
	var maxPct float64
	var logs []string
	sc := Scanner{
		Runner:  r,
		Options: Options{ZAP: true},
		OnProgress: func(step string, pct float64) {
			if step != "" {
				steps = append(steps, step)
			}
			if pct > maxPct {
				maxPct = pct
			}
		},
		OnLog: func(line string) { logs = append(logs, line) },
	}
	hosts := []model.Host{{Address: "127.0.0.1", Services: []model.Service{web(8080, "http", "")}}}
	res := sc.Run(context.Background(), hosts, []string{"127.0.0.1"})

	// Missing templates should produce a friendly hint, and context.Canceled
	// should not be recorded as a check error.
	if len(res.Errors) != 1 || res.Errors[0].CheckID != NucleiCheck || !strings.Contains(res.Errors[0].Error, "nuclei -update-templates") {
		t.Fatalf("unexpected errors: %+v", res.Errors)
	}
	if !slices.Contains(steps, "ZAP: crawling with spider") || !slices.Contains(steps, "ZAP: running active scan") {
		t.Errorf("expected ZAP milestone steps, got %v", steps)
	}
	if maxPct < 50 {
		t.Errorf("expected progress to advance, got maxPct=%.1f", maxPct)
	}
	if len(logs) == 0 {
		t.Error("expected live log lines to be emitted")
	}
}
