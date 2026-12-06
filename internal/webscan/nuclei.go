// Runs Nuclei on the web servers and reads its JSON lines into findings.

package webscan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/model"
)

// excludedTags are the template tags the safe run leaves out: anything that
// can take a site down or change it, fuzzing (that's the opt-in run), and
// plain technology detection, which isn't a problem.
const excludedTags = "dos,intrusive,fuzz,tech"

// excludedIDs are templates our own checks already cover.
const excludedIDs = "http-missing-security-headers"

// nucleiArgs are the flags for one Nuclei run. It reads the URLs from stdin.
// dast runs the fuzzing templates on crawled links instead of the safe ones.
func nucleiArgs(dast bool) []string {
	args := []string{
		"-jsonl", "-silent", "-nc", // one JSON finding per line, nothing else
		"-stats", "-si", "5", // periodic progress stats on stderr every 5s
		"-duc", // no update checks during a scan, nuqs update does that
		"-ni",  // no out-of-band callbacks to outside servers
		"-or",  // leave the raw requests and responses out
		"-fhr", // follow redirects, but only on the same host
		"-rl", rateLimit,
		"-timeout", "10",
	}
	if dast {
		return append(args, "-dast")
	}
	return append(args, "-etags", excludedTags, "-eid", excludedIDs)
}

var nucleiPctRe = regexp.MustCompile(`Percent:\s*(\d+(?:\.\d+)?)%`)

// nuclei runs Nuclei on the URLs. targets are used to match its findings
// back to hosts and ports. It returns what it found even when Nuclei failed
// part way.
func (s *Scanner) nuclei(ctx context.Context, targets []Target, urls []string, dast bool, onProgress func(frac float64)) ([]Found, error) {
	ctx, cancel := context.WithTimeout(ctx, NucleiTimeout)
	defer cancel()
	var out bytes.Buffer
	err := s.runTool(ctx, "nuclei", nucleiArgs(dast), strings.NewReader(strings.Join(urls, "\n")+"\n"), &out, func(line string) {
		s.log("nuclei: " + line)
		if onProgress != nil {
			if m := nucleiPctRe.FindStringSubmatch(line); len(m) == 2 {
				if pct, perr := strconv.ParseFloat(m[1], 64); perr == nil && pct > 0 {
					if pct > 100 {
						pct = 100
					}
					onProgress(pct / 100)
				}
			}
		}
	})
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "no templates provided for scan") {
		err = errors.New("nuclei templates aren't downloaded yet; run: nuclei -update-templates")
	}
	return parseNuclei(&out, targets), err
}

// nucleiEvent is the part of one Nuclei JSON line we use.
type nucleiEvent struct {
	TemplateID string `json:"template-id"`
	Info       struct {
		Name           string  `json:"name"`
		Description    string  `json:"description"`
		Remediation    string  `json:"remediation"`
		Severity       string  `json:"severity"`
		Reference      strList `json:"reference"`
		Classification *struct {
			CVEID strList `json:"cve-id"`
		} `json:"classification"`
	} `json:"info"`
	Host      string   `json:"host"`
	Port      string   `json:"port"`
	URL       string   `json:"url"`
	Matched   string   `json:"matched-at"`
	Extracted []string `json:"extracted-results"`
	Param     string   `json:"fuzzing_parameter"`
	Error     string   `json:"error"`
}

// strList reads a JSON string or list of strings. Nuclei writes either,
// depending on how many values the template has.
type strList []string

// UnmarshalJSON accepts "a", ["a", "b"] and null.
func (l *strList) UnmarshalJSON(b []byte) error {
	var list []string
	if err := json.Unmarshal(b, &list); err == nil {
		*l = list
		return nil
	}
	var one string
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*l = nil
	if one != "" {
		*l = strList{one}
	}
	return nil
}

// parseNuclei reads Nuclei's JSON lines. Lines that aren't findings, or
// that point outside the targets, are skipped.
func parseNuclei(r io.Reader, targets []Target) []Found {
	byKey := index(targets)
	g := newGroup()
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadBytes('\n')
		if ev, ok := decodeNuclei(line); ok {
			if t, ok := nucleiTarget(ev, byKey); ok {
				f, at := nucleiFinding(ev, t)
				g.add(f, at)
			}
		}
		if err != nil {
			break
		}
	}
	return g.findings(func(f *Found, at string) {
		ev := "Nuclei matched it"
		if at != "" {
			ev += " at " + at
		}
		f.Evidence = ev + "." + f.Evidence
	})
}

func decodeNuclei(line []byte) (nucleiEvent, bool) {
	line = bytes.TrimSpace(line)
	if len(line) == 0 || line[0] != '{' {
		return nucleiEvent{}, false
	}
	var ev nucleiEvent
	if err := json.Unmarshal(line, &ev); err != nil || ev.TemplateID == "" || ev.Error != "" {
		return nucleiEvent{}, false
	}
	return ev, true
}

// nucleiTarget finds which target a finding is on, from the URL it matched.
func nucleiTarget(ev nucleiEvent, byKey map[string]Target) (Target, bool) {
	for _, raw := range []string{ev.Matched, ev.URL, ev.Host} {
		if k, ok := key(raw); ok {
			if t, ok := byKey[k]; ok {
				return t, true
			}
		}
	}
	if ev.Host != "" && ev.Port != "" {
		t, ok := byKey[strings.ToLower(ev.Host)+":"+ev.Port]
		return t, ok
	}
	return Target{}, false
}

// nucleiFinding turns one hit into a finding. Its evidence holds the extra
// details, the matched URLs are added in front once all hits are grouped.
func nucleiFinding(ev nucleiEvent, t Target) (Found, string) {
	id := checkID("nuclei", ev.TemplateID)
	title := strings.TrimSpace(ev.Info.Name)
	if title == "" {
		title = ev.TemplateID
	}
	var extra string
	if ev.Param != "" {
		extra += " Fuzzed parameter: " + ev.Param + "."
	}
	if len(ev.Extracted) > 0 {
		vals := ev.Extracted
		if len(vals) > 3 {
			vals = vals[:3]
		}
		extra += " Found: " + short(strings.Join(vals, ", "), 200) + "."
	}
	if d := strings.TrimSpace(ev.Info.Description); d != "" {
		extra += " " + short(d, 300)
	}
	extra += " (Nuclei template " + ev.TemplateID + ")"
	fix := strings.TrimSpace(ev.Info.Remediation)
	if fix == "" {
		fix = "Look at what Nuclei matched and fix, update or remove it."
		for _, ref := range ev.Info.Reference {
			if strings.HasPrefix(ref, "https://") || strings.HasPrefix(ref, "http://") {
				fix += " More about it: " + ref
				break
			}
		}
	}
	var cves []string
	if ev.Info.Classification != nil {
		for _, c := range ev.Info.Classification.CVEID {
			if c = strings.ToUpper(strings.TrimSpace(c)); advisory.IsCVE(c) {
				cves = append(cves, c)
			}
		}
	}
	at := ev.Matched
	if at == "" {
		at = ev.URL
	}
	return Found{
		Finding: model.Finding{
			ID:         model.FindingID(t.Host, id, t.Port, "tcp"),
			CheckID:    id,
			Title:      title,
			Severity:   nucleiSeverity(ev.Info.Severity),
			Confidence: model.Confirmed,
			Host:       t.Host,
			Port:       t.Port,
			Protocol:   "tcp",
			Evidence:   extra,
			Fix:        fix,
		},
		CVEs: cves,
	}, at
}

// nucleiSeverity maps Nuclei's severity names. "unknown" counts as info.
func nucleiSeverity(name string) model.Severity {
	sev, err := model.ParseSeverity(name)
	if err != nil {
		return model.Info
	}
	return sev
}
