// Package webscan tests the web servers a scan found, using outside tools.
//
// Nmap finds the web servers, then:
//
//  1. Nuclei runs its templates for known problems, like CVEs, exposed
//     files, default logins and misconfigurations. Only safe templates run,
//     nothing that can break or change the site.
//  2. With Fuzz, Katana crawls each site and Nuclei fuzzes the links it
//     found for injection bugs like XSS and SQL injection. This sends
//     attacks, so it's opt-in.
//  3. With ZAP, OWASP ZAP crawls each site and runs its active scan from
//     Docker. It's the deepest test and the slowest, also opt-in.
//
// The tools are separate programs, the same way Nmap is. Nuqs runs them and
// reads their output. Every URL they get is a web server Nmap found on a
// scanned host, and crawled links to anywhere else are dropped, so a web
// test never leaves the scan's scope. Nothing is sent to outside servers:
// Nuclei's out-of-band callbacks (interactsh) are turned off.
package webscan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
)

// Check IDs used for errors, when a tool couldn't run.
const (
	TestsCheck  = "web-tests"
	NucleiCheck = "web-nuclei"
	CrawlCheck  = "web-crawl"
	ZAPCheck    = "web-zap"
)

// How long each tool may run before we stop it.
var (
	NucleiTimeout = 30 * time.Minute
	CrawlTimeout  = 10 * time.Minute
	ZAPTimeout    = 60 * time.Minute
)

// rateLimit is how many requests per second Nuclei and Katana may send.
// Their default is 150, which is a lot for a small app.
const rateLimit = "50"

// Options says which tests run. Nuclei's safe templates always run.
type Options struct {
	Fuzz bool // crawl with Katana and fuzz the links with Nuclei
	ZAP  bool // run OWASP ZAP's crawl and active scan in Docker
}

// Scanner runs the web tests.
type Scanner struct {
	// Runner runs the tools. Nil means ExecRunner.
	Runner  Runner
	Options Options
	// Progress is told what's happening, like "Testing 2 web servers with
	// Nuclei". Optional.
	Progress func(step string)
	// OnProgress is told both the current step and overall web-test percent
	// (0 to 100). Optional.
	OnProgress func(step string, pct float64)
	// OnLog receives concise live output lines from the web tools. Optional.
	OnLog func(line string)
	// GOOS picks how Docker reaches the targets. Empty means runtime.GOOS.
	GOOS string
}

// Target is one web server to test.
type Target struct {
	URL  string // like "https://shop.example.com:8443", what the tools get
	Host string // the host's address in the report
	Port int
}

// Found is one finding, plus the CVEs it proves, if any.
type Found struct {
	model.Finding
	CVEs []string
}

// Result is what the web tests found.
type Result struct {
	Findings []Found
	Errors   []engine.CheckError
}

// Targets lists the web servers among the hosts. When the user typed a
// host name and Nmap reports it for the host, the URL uses the name, since
// many sites only answer on their name. Otherwise it uses the address.
func Targets(hosts []model.Host, typed []string) []Target {
	names := map[string]bool{}
	for _, t := range typed {
		names[strings.ToLower(t)] = true
	}
	var out []Target
	seen := map[string]bool{}
	for _, h := range hosts {
		name := h.Address
		for _, hn := range h.Hostnames {
			if names[strings.ToLower(hn)] {
				name = hn
				break
			}
		}
		for _, svc := range h.Services {
			if !isWeb(svc) {
				continue
			}
			scheme := "http"
			if svc.Tunnel == "ssl" || strings.HasPrefix(svc.Name, "https") {
				scheme = "https"
			}
			u := baseURL(scheme, name, svc.Port)
			if seen[u] {
				continue
			}
			seen[u] = true
			out = append(out, Target{URL: u, Host: h.Address, Port: svc.Port})
		}
	}
	return out
}

// isWeb reports whether Nmap thinks the service speaks HTTP.
func isWeb(svc model.Service) bool {
	name := strings.ToLower(svc.Name)
	return svc.Protocol == "tcp" && strings.HasPrefix(name, "http") && name != "http-rpc-epmap"
}

// baseURL builds "scheme://host[:port]", leaving out the scheme's default port.
func baseURL(scheme, host string, port int) string {
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return scheme + "://" + host
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))
}

// key turns a URL into "host:port", lower case, with the scheme's default
// port filled in. Tool output is matched back to targets with it.
func key(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "http":
			port = "80"
		case "https":
			port = "443"
		default:
			return "", false
		}
	}
	return strings.ToLower(u.Hostname()) + ":" + port, true
}

// index maps each target's "host:port" to the target.
func index(targets []Target) map[string]Target {
	m := make(map[string]Target, len(targets))
	for _, t := range targets {
		if k, ok := key(t.URL); ok {
			m[k] = t
		}
	}
	return m
}

// Run tests every web server among the hosts. typed are the targets the
// user entered, used to pick host names (see Targets).
func (s *Scanner) Run(ctx context.Context, hosts []model.Host, typed []string) Result {
	var res Result
	targets := Targets(hosts, typed)
	if len(targets) == 0 {
		res.Errors = append(res.Errors, engine.CheckError{CheckID: TestsCheck,
			Error: "no web servers found on the scanned ports, so there was nothing to test"})
		return res
	}
	fail := func(id string, err error) {
		if errors.Is(err, context.Canceled) {
			return
		}
		res.Errors = append(res.Errors, engine.CheckError{CheckID: id, Error: err.Error()})
	}

	// Divide 0..100% of the web-tests phase across the enabled tools.
	wNuclei := 20.0
	wCrawl, wFuzz, wZAP := 0.0, 0.0, 0.0
	if s.Options.Fuzz {
		wCrawl, wFuzz = 15.0, 20.0
	}
	if s.Options.ZAP {
		wZAP = 65.0
	}
	totalW := wNuclei + wCrawl + wFuzz + wZAP
	scale := func(w float64) float64 { return w / totalW * 100 }
	nucleiLo, nucleiHi := 0.0, scale(wNuclei)
	crawlLo, crawlHi := nucleiHi, nucleiHi+scale(wCrawl)
	fuzzLo, fuzzHi := crawlHi, crawlHi+scale(wFuzz)
	zapLo, zapHi := fuzzHi, 100.0

	s.log("Web targets: " + strings.Join(urls(targets), ", "))

	nucleiOK := s.installed("nuclei", NucleiCheck, &res)
	if nucleiOK {
		step := fmt.Sprintf("Testing %s with Nuclei", plural(len(targets), "web server", "web servers"))
		s.progressPct(step, nucleiLo)
		s.log(step + "...")
		found, err := s.nuclei(ctx, targets, urls(targets), false, func(frac float64) {
			s.progressPct(step, nucleiLo+(nucleiHi-nucleiLo)*frac)
		})
		res.Findings = append(res.Findings, found...)
		if err != nil {
			fail(NucleiCheck, err)
			if !errors.Is(err, context.Canceled) {
				s.log("Nuclei error: " + err.Error())
			}
		} else {
			s.log(fmt.Sprintf("Nuclei finished (%s)", plural(len(found), "finding", "findings")))
		}
		s.progressPct("", nucleiHi)
	}
	if s.Options.Fuzz && ctx.Err() == nil {
		switch {
		case !nucleiOK:
			fail(CrawlCheck, fmt.Errorf("fuzzing needs Nuclei too, so it was skipped"))
		case s.installed("katana", CrawlCheck, &res):
			step := "Crawling the web servers with Katana"
			s.progressPct(step, crawlLo)
			s.log(step + "...")
			links, err := s.crawl(ctx, targets)
			if err != nil {
				fail(CrawlCheck, err)
				if !errors.Is(err, context.Canceled) {
					s.log("Katana error: " + err.Error())
				}
			} else {
				s.log(fmt.Sprintf("Katana found %s to fuzz", plural(len(links), "link", "links")))
			}
			s.progressPct("", crawlHi)
			if len(links) > 0 && ctx.Err() == nil {
				fuzzStep := fmt.Sprintf("Fuzzing %s with Nuclei", plural(len(links), "link", "links"))
				s.progressPct(fuzzStep, fuzzLo)
				s.log(fuzzStep + "...")
				found, err := s.nuclei(ctx, targets, links, true, func(frac float64) {
					s.progressPct(fuzzStep, fuzzLo+(fuzzHi-fuzzLo)*frac)
				})
				res.Findings = append(res.Findings, found...)
				if err != nil {
					fail(NucleiCheck, err)
					if !errors.Is(err, context.Canceled) {
						s.log("Nuclei fuzz error: " + err.Error())
					}
				} else {
					s.log(fmt.Sprintf("Nuclei fuzzing finished (%s)", plural(len(found), "finding", "findings")))
				}
			}
			s.progressPct("", fuzzHi)
		}
	}
	if s.Options.ZAP && ctx.Err() == nil && s.installed("docker", ZAPCheck, &res) {
		step := fmt.Sprintf("Scanning %s with ZAP, this takes a while", plural(len(targets), "web server", "web servers"))
		s.progressPct(step, zapLo)
		s.log(step + "...")
		found, err := s.zap(ctx, targets, func(subStep string, frac float64) {
			if subStep == "" {
				subStep = step
			}
			s.progressPct(subStep, zapLo+(zapHi-zapLo)*frac)
		})
		res.Findings = append(res.Findings, found...)
		if err != nil {
			fail(ZAPCheck, err)
			if !errors.Is(err, context.Canceled) {
				s.log("ZAP error: " + err.Error())
			}
		} else {
			s.log(fmt.Sprintf("OWASP ZAP finished (%s)", plural(len(found), "finding", "findings")))
		}
		s.progressPct("", zapHi)
	}
	return res
}

// installed says whether a tool is in PATH, and records why not.
func (s *Scanner) installed(tool, checkID string, res *Result) bool {
	if _, err := s.runner().LookPath(tool); err != nil {
		res.Errors = append(res.Errors, engine.CheckError{CheckID: checkID, Error: InstallHint(tool, s.goos())})
		return false
	}
	return true
}

// InstallHint says how to install a tool the web tests need.
func InstallHint(tool, goos string) string {
	switch tool {
	case "nuclei":
		if goos == "darwin" {
			return "Nuclei isn't installed. Install it with: brew install nuclei"
		}
		return "Nuclei isn't installed. Install it with: go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
	case "katana":
		if goos == "darwin" {
			return "Katana isn't installed, it crawls the sites for fuzzing. Install it with: brew install katana"
		}
		return "Katana isn't installed, it crawls the sites for fuzzing. Install it with: go install github.com/projectdiscovery/katana/cmd/katana@latest"
	case "docker":
		return "Docker isn't installed, ZAP runs in it. Install Docker (or Colima on macOS) and start it."
	}
	return tool + " isn't installed."
}

func (s *Scanner) runner() Runner {
	if s.Runner == nil {
		return ExecRunner{}
	}
	return s.Runner
}

func (s *Scanner) goos() string {
	if s.GOOS == "" {
		return runtime.GOOS
	}
	return s.GOOS
}

func (s *Scanner) progress(step string) {
	if s.Progress != nil && step != "" {
		s.Progress(step)
	}
}

func (s *Scanner) progressPct(step string, pct float64) {
	if s.OnProgress != nil {
		s.OnProgress(step, pct)
	}
	if s.Progress != nil && step != "" {
		s.Progress(step)
	}
}

func (s *Scanner) log(line string) {
	if s.OnLog != nil && line != "" {
		s.OnLog(line)
	}
}

func (s *Scanner) runTool(ctx context.Context, name string, args []string, stdin io.Reader, stdout io.Writer, onLine func(string)) error {
	r := s.runner()
	if sr, ok := r.(StreamRunner); ok {
		return sr.RunStream(ctx, name, args, stdin, stdout, onLine)
	}
	return r.Run(ctx, name, args, stdin, stdout)
}

func urls(targets []Target) []string {
	out := make([]string, 0, len(targets))
	for _, t := range targets {
		out = append(out, t.URL)
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Merge adds what the web tests found to the report. When a Nuclei finding
// proves a CVE that version matching already reported on the same port,
// that CVE finding becomes confirmed instead of being reported twice.
func Merge(rep *engine.Report, res Result) {
	for _, f := range res.Findings {
		merged := false
		for i := range rep.Findings {
			old := &rep.Findings[i]
			if old.Host == f.Host && old.Port == f.Port && slices.Contains(f.CVEs, old.CheckID) {
				old.Confidence = model.Confirmed
				old.Evidence = strings.TrimSpace(old.Evidence + " " + f.Evidence)
				merged = true
			}
		}
		if !merged {
			rep.Findings = append(rep.Findings, f.Finding)
		}
	}
	rep.Errors = append(rep.Errors, res.Errors...)
	rep.Sort()
}

// group collects tool hits into one finding per check, host and port, so
// a template that matched ten paths is one finding with ten URLs.
type group struct {
	order []string
	byID  map[string]*Found
	urls  map[string][]string
	extra map[string]int // URLs past the ones we keep
}

// maxURLs is how many matched URLs one finding lists.
const maxURLs = 5

func newGroup() *group {
	return &group{byID: map[string]*Found{}, urls: map[string][]string{}, extra: map[string]int{}}
}

// add records one hit. f is used the first time its finding ID is seen.
func (g *group) add(f Found, at string) {
	id := f.ID
	if _, ok := g.byID[id]; !ok {
		g.order = append(g.order, id)
		g.byID[id] = &f
	}
	if at == "" || slices.Contains(g.urls[id], at) {
		return
	}
	if len(g.urls[id]) < maxURLs {
		g.urls[id] = append(g.urls[id], at)
	} else {
		g.extra[id]++
	}
}

// findings returns the grouped findings. evidence builds each one's
// evidence from its matched URLs.
func (g *group) findings(evidence func(f *Found, at string)) []Found {
	out := make([]Found, 0, len(g.order))
	for _, id := range g.order {
		f := g.byID[id]
		at := strings.Join(g.urls[id], ", ")
		if n := g.extra[id]; n > 0 {
			at += fmt.Sprintf(" and %d more", n)
		}
		evidence(f, at)
		out = append(out, *f)
	}
	return out
}

// checkID turns a tool's rule name into a check ID like "nuclei-git-config":
// lower case words joined by dashes.
func checkID(prefix, name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return prefix + "-" + strings.TrimSuffix(b.String(), "-")
}

// short cuts text to n characters at a word, for evidence.
func short(text string, n int) string {
	r := []rune(strings.Join(strings.Fields(text), " "))
	if len(r) <= n {
		return string(r)
	}
	cut := n
	for i := n; i > n/2; i-- {
		if r[i] == ' ' {
			cut = i
			break
		}
	}
	return strings.TrimRight(string(r[:cut]), " ,.;:") + "..."
}
