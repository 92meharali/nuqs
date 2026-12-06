// Crawls the web servers with Katana to find links worth fuzzing.

package webscan

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/url"
	"strings"
)

// maxLinks is how many crawled links get fuzzed. Fuzzing sends many
// requests per link, so a big site is cut short instead of taking hours.
const maxLinks = 500

// katanaArgs are the flags for crawling. It reads the start URLs from stdin
// and prints one link per line.
func katanaArgs() []string {
	return []string{
		"-silent", "-nc", "-duc",
		"-d", "3", // three clicks deep
		"-jc",         // read links out of JavaScript files too
		"-fs", "fqdn", // stay on the exact host name
		"-ct", "3m", // at most three minutes per site
		"-rl", rateLimit,
		"-timeout", "10",
	}
}

// crawl runs Katana and returns the links worth fuzzing.
func (s *Scanner) crawl(ctx context.Context, targets []Target) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, CrawlTimeout)
	defer cancel()
	var out bytes.Buffer
	err := s.runTool(ctx, "katana", katanaArgs(), strings.NewReader(strings.Join(urls(targets), "\n")+"\n"), &out, func(line string) {
		s.log("katana: " + line)
	})
	return fuzzable(&out, targets), err
}

// fuzzable keeps the crawled links that are on one of the targets and have
// query parameters to fuzz. Katana is told to stay on each host, and this
// makes sure: a link to any other host or port is dropped.
func fuzzable(r io.Reader, targets []Target) []string {
	byKey := index(targets)
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() && len(out) < maxLinks {
		link := strings.TrimSpace(sc.Text())
		u, err := url.Parse(link)
		if err != nil || u.RawQuery == "" || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		k, ok := key(link)
		if !ok {
			continue
		}
		t, ok := byKey[k]
		if !ok || !strings.HasPrefix(link, t.URL) {
			continue // another host, or the same host and port over the other scheme
		}
		if !seen[link] {
			seen[link] = true
			out = append(out, link)
		}
	}
	return out
}
