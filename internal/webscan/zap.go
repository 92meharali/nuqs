// Runs OWASP ZAP's crawl and active scan in Docker and reads its JSON report.

package webscan

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

// ZAPImage is the Docker image ZAP runs from.
const ZAPImage = "zaproxy/zap-stable"

// Minutes ZAP may spend on each part of its scan.
const (
	zapSpiderMinutes  = 5
	zapPassiveMinutes = 5
	zapActiveMinutes  = 30
)

// dockerHost is how a container reaches the computer it runs on, on
// Docker Desktop and Colima.
const dockerHost = "host.docker.internal"

// zapScript runs inside the container. It saves the plan from stdin, runs
// it with ZAP's progress on stderr, and prints the report on stdout. Nothing
// is mounted, so it works the same with every Docker setup.
const zapScript = "cat > /home/zap/plan.yaml; zap.sh -cmd -autorun /home/zap/plan.yaml >&2; cat /home/zap/zap-report.json"

var zapPctRe = regexp.MustCompile(`(\d{1,3})%`)

// zap runs ZAP on the targets.
func (s *Scanner) zap(ctx context.Context, targets []Target, onProgress func(step string, frac float64)) ([]Found, error) {
	ctx, cancel := context.WithTimeout(ctx, ZAPTimeout)
	defer cancel()
	// On Linux the container shares the host's network, so it reaches
	// everything this computer can, loopback included. Docker Desktop and
	// Colima run containers in a VM, there loopback targets go through
	// host.docker.internal instead.
	args := []string{"run", "--rm", "-i"}
	hostNet := s.goos() == "linux"
	if hostNet {
		args = append(args, "--network", "host")
	} else {
		args = append(args, "--add-host", dockerHost+":host-gateway")
	}
	args = append(args, ZAPImage, "sh", "-c", zapScript)

	seen := make([]Target, len(targets)) // the targets as ZAP sees them
	for i, t := range targets {
		seen[i] = t
		if !hostNet {
			seen[i].URL = viaDockerHost(t.URL)
		}
	}
	var out bytes.Buffer
	var lastPullLog time.Time
	stage := ""
	err := s.runTool(ctx, "docker", args, strings.NewReader(zapPlan(seen)), &out, func(line string) {
		low := strings.ToLower(line)
		isPull := strings.Contains(low, "downloading") || strings.Contains(low, "extracting") || strings.Contains(low, "waiting") || strings.Contains(low, "verifying checksum")
		if isPull {
			if time.Since(lastPullLog) >= 3*time.Second {
				lastPullLog = time.Now()
				s.log("docker: " + line)
			}
			if onProgress != nil {
				onProgress("Pulling OWASP ZAP Docker image (first run only)", 0.05)
			}
			return
		}
		if strings.Contains(low, "unable to find image") || strings.Contains(low, "pulling from") || strings.Contains(low, "pull complete") || strings.HasPrefix(low, "digest:") || strings.HasPrefix(low, "status: downloaded") {
			s.log("docker: " + line)
			if onProgress != nil {
				onProgress("Pulling OWASP ZAP Docker image (first run only)", 0.08)
			}
			return
		}
		s.log("zap: " + line)
		if onProgress == nil {
			return
		}
		switch {
		case strings.Contains(low, "job spider started"):
			stage = "spider"
			onProgress("ZAP: crawling with spider", 0.15)
		case strings.Contains(low, "job spider finished"):
			stage = ""
			onProgress("ZAP: spider finished", 0.30)
		case strings.Contains(low, "job passivescan-wait started"):
			stage = "passive"
			onProgress("ZAP: running passive scan", 0.32)
		case strings.Contains(low, "job passivescan-wait finished"):
			stage = ""
			onProgress("ZAP: passive scan finished", 0.40)
		case strings.Contains(low, "job activescan started"):
			stage = "active"
			onProgress("ZAP: running active scan", 0.42)
		case strings.Contains(low, "job activescan finished"):
			stage = ""
			onProgress("ZAP: active scan finished", 0.92)
		case strings.Contains(low, "job report started"):
			stage = "report"
			onProgress("ZAP: writing report", 0.95)
		case strings.Contains(low, "job report finished"):
			stage = ""
			onProgress("ZAP: report ready", 0.98)
		default:
			if m := zapPctRe.FindStringSubmatch(line); len(m) == 2 {
				if pct, perr := strconv.Atoi(m[1]); perr == nil && pct >= 0 && pct <= 100 {
					switch stage {
					case "spider":
						onProgress("ZAP: crawling with spider", 0.15+0.15*float64(pct)/100)
					case "active":
						onProgress("ZAP: running active scan", 0.42+0.50*float64(pct)/100)
					}
				}
			}
		}
	})
	found, perr := parseZAP(&out, seen)
	if err == nil && perr != nil {
		err = perr
	}
	return found, err
}

// viaDockerHost swaps a loopback host in the URL for host.docker.internal.
func viaDockerHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	if !strings.EqualFold(h, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return raw
	}
	if p := u.Port(); p != "" {
		u.Host = net.JoinHostPort(dockerHost, p)
	} else {
		u.Host = dockerHost
	}
	return u.String()
}

// zapPlan writes ZAP's automation plan: crawl, wait for the passive scan,
// actively attack, then write a JSON report. Only URLs on the targets are
// in its context, so the active scan doesn't leave them.
func zapPlan(targets []Target) string {
	var b strings.Builder
	b.WriteString("env:\n  contexts:\n    - name: nuqs\n      urls:\n")
	for _, t := range targets {
		fmt.Fprintf(&b, "        - %s\n", yamlQuote(t.URL))
	}
	b.WriteString("      includePaths:\n")
	for _, t := range targets {
		fmt.Fprintf(&b, "        - %s\n", yamlQuote(`\Q`+t.URL+`\E([/?#].*)?`))
	}
	b.WriteString("  parameters:\n    failOnError: false\n    progressToStdout: true\n")
	b.WriteString("jobs:\n")
	fmt.Fprintf(&b, "  - type: spider\n    parameters:\n      maxDuration: %d\n", zapSpiderMinutes)
	fmt.Fprintf(&b, "  - type: passiveScan-wait\n    parameters:\n      maxDuration: %d\n", zapPassiveMinutes)
	fmt.Fprintf(&b, "  - type: activeScan\n    parameters:\n      maxScanDurationInMins: %d\n", zapActiveMinutes)
	b.WriteString("  - type: report\n    parameters:\n      template: traditional-json\n      reportDir: /home/zap\n      reportFile: zap-report\n")
	return b.String()
}

// yamlQuote writes s as a single-quoted YAML string, where nothing is an
// escape except a doubled quote.
func yamlQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// zapReport is the part of ZAP's traditional-json report we use.
type zapReport struct {
	Site []struct {
		Alerts []zapAlert `json:"alerts"`
	} `json:"site"`
}

type zapAlert struct {
	PluginID   string `json:"pluginid"`
	AlertRef   string `json:"alertRef"`
	Name       string `json:"alert"`
	Risk       string `json:"riskcode"`
	Confidence string `json:"confidence"`
	Desc       string `json:"desc"`
	Solution   string `json:"solution"`
	Instances  []struct {
		URI      string `json:"uri"`
		Method   string `json:"method"`
		Param    string `json:"param"`
		Evidence string `json:"evidence"`
	} `json:"instances"`
}

// parseZAP reads the report. An empty output means ZAP didn't get to write
// one, that's an error. Alerts outside the targets are skipped.
func parseZAP(r io.Reader, targets []Target) ([]Found, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil, fmt.Errorf("ZAP didn't write a report")
	}
	var rep zapReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, fmt.Errorf("reading ZAP's report: %w", err)
	}
	byKey := index(targets)
	g := newGroup()
	for _, site := range rep.Site {
		for _, a := range site.Alerts {
			if a.Confidence == "0" { // ZAP marked it a false positive
				continue
			}
			for _, in := range a.Instances {
				k, ok := key(in.URI)
				if !ok {
					continue
				}
				t, ok := byKey[k]
				if !ok {
					continue
				}
				at := in.URI
				if in.Method != "" && in.Method != "GET" {
					at = in.Method + " " + at
				}
				if in.Param != "" {
					at += " (" + in.Param + ")"
				}
				g.add(zapFinding(a, t), at)
			}
		}
	}
	return g.findings(func(f *Found, at string) {
		f.Evidence = "ZAP found it at " + at + "." + f.Evidence
	}), nil
}

// zapFinding turns one alert on one target into a finding. Its evidence
// holds the description, the URLs are added in front once grouped.
func zapFinding(a zapAlert, t Target) Found {
	ref := a.AlertRef
	if ref == "" {
		ref = a.PluginID
	}
	id := checkID("zap", ref)
	conf := model.Inferred
	if a.Confidence == "3" || a.Confidence == "4" { // high, or confirmed by a person
		conf = model.Confirmed
	}
	var extra string
	if d := plain(a.Desc); d != "" {
		extra = " " + short(d, 300)
	}
	extra += " (ZAP rule " + ref + ")"
	fix := plain(a.Solution)
	if fix == "" {
		fix = "Look at the URLs ZAP flagged and fix how the app handles them."
	}
	return Found{Finding: model.Finding{
		ID:         model.FindingID(t.Host, id, t.Port, "tcp"),
		CheckID:    id,
		Title:      a.Name,
		Severity:   zapSeverity(a.Risk),
		Confidence: conf,
		Host:       t.Host,
		Port:       t.Port,
		Protocol:   "tcp",
		Evidence:   extra,
		Fix:        fix,
	}}
}

// zapSeverity maps ZAP's risk codes: 3 high, 2 medium, 1 low, 0 info.
func zapSeverity(code string) model.Severity {
	switch code {
	case "3":
		return model.High
	case "2":
		return model.Medium
	case "1":
		return model.Low
	default:
		return model.Info
	}
}

var tags = regexp.MustCompile(`<[^>]*>`)

// plain turns ZAP's HTML paragraphs into one line of text.
func plain(s string) string {
	return strings.Join(strings.Fields(html.UnescapeString(tags.ReplaceAllString(s, " "))), " ")
}
