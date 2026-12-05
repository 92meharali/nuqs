// Reads Wi-Fi networks on Linux from iw, which shows each beacon's RSN bits.

package wifi

import (
	"bufio"
	"bytes"
	"context"
	"math"
	"strconv"
	"strings"

	"github.com/nuqs-org/nuqs/internal/model"
)

// scanLinux asks iw for a fresh scan, which needs root. Without root it
// reads the last scan the system did instead, which is usually seconds old.
func scanLinux(ctx context.Context, r Runner) (Result, error) {
	out, err := r.Run(ctx, "iw", "dev")
	if err != nil {
		return Result{}, err
	}
	iface, connected := parseIWDev(out)
	if iface == "" {
		return Result{}, ErrNoInterface
	}
	res := Result{Connected: connected}
	out, err = r.Run(ctx, "iw", "dev", iface, "scan")
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		out, err = r.Run(ctx, "iw", "dev", iface, "scan", "dump")
		if err != nil {
			return Result{}, err
		}
		res.Note = "Showing the networks from the system's last Wi-Fi scan. Run as root for a fresh scan."
	}
	res.APs = parseIWScan(out)
	return res, nil
}

// parseIWDev finds the first Wi-Fi interface in "iw dev" and the network
// it's connected to.
func parseIWDev(out []byte) (iface, ssid string) {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "Interface "):
			if iface != "" {
				return iface, ssid // only the first interface
			}
			iface = strings.TrimSpace(strings.TrimPrefix(line, "Interface "))
		case strings.HasPrefix(line, "ssid ") && iface != "":
			ssid = unescapeSSID(strings.TrimPrefix(line, "ssid "))
		}
	}
	return iface, ssid
}

// parseIWScan reads every "BSS" block of "iw dev <if> scan".
func parseIWScan(out []byte) []model.AccessPoint {
	var aps []model.AccessPoint
	var cur *iwBSS
	finish := func() {
		if cur != nil {
			aps = append(aps, cur.accessPoint())
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		raw := sc.Text()
		if strings.HasPrefix(raw, "BSS ") {
			finish()
			cur = &iwBSS{bssid: bssidFrom(raw), associated: strings.Contains(raw, "-- associated")}
			continue
		}
		if cur == nil {
			continue
		}
		cur.line(raw)
	}
	finish()
	return aps
}

// iwBSS collects one BSS block while it's read.
type iwBSS struct {
	bssid, ssid   string
	freq, signal  int
	privacy       bool   // the capability line has "Privacy", so it's encrypted
	section       string // the top level field the line belongs to, like "RSN"
	rsn, wpa      bool
	associated    bool // this computer is connected to it
	auth, rsnCaps string
}

func (b *iwBSS) line(raw string) {
	if strings.HasPrefix(raw, "\t") && !strings.HasPrefix(raw, "\t\t") {
		// A top level field, like "\tRSN:\t * Version: 1" or "\tSSID: Home".
		key, _, _ := strings.Cut(strings.TrimPrefix(raw, "\t"), ":")
		b.section = key
	}
	line := strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(line, "freq:"):
		f, _ := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(line, "freq:")), 64)
		b.freq = int(f)
	case strings.HasPrefix(line, "signal:"):
		fields := strings.Fields(strings.TrimPrefix(line, "signal:"))
		if len(fields) > 0 {
			s, _ := strconv.ParseFloat(fields[0], 64)
			b.signal = int(math.Round(s))
		}
	case strings.HasPrefix(line, "SSID:"):
		b.ssid = unescapeSSID(strings.TrimSpace(strings.TrimPrefix(line, "SSID:")))
	case strings.HasPrefix(line, "capability:"):
		b.privacy = strings.Contains(line, "Privacy")
	case strings.HasPrefix(line, "RSN:"):
		b.rsn = true
	case strings.HasPrefix(line, "WPA:"):
		b.wpa = true
	}
	if b.section != "RSN" {
		return
	}
	// RSN details are lines like "* Authentication suites: PSK SAE".
	item := strings.TrimSpace(strings.TrimPrefix(line, "RSN:"))
	item = strings.TrimSpace(strings.TrimPrefix(item, "*"))
	switch {
	case strings.HasPrefix(item, "Authentication suites:"):
		b.auth = strings.TrimSpace(strings.TrimPrefix(item, "Authentication suites:"))
	case strings.HasPrefix(item, "Capabilities:"):
		b.rsnCaps = strings.TrimSpace(strings.TrimPrefix(item, "Capabilities:"))
	}
}

func (b *iwBSS) accessPoint() model.AccessPoint {
	ap := model.AccessPoint{SSID: b.ssid, BSSID: b.bssid, Channel: channel(b.freq), Band: band(b.freq), Signal: b.signal, Connected: b.associated}
	ap.Security = b.security()
	switch {
	case !b.rsn:
		ap.PMF = model.PMFNone // only RSN (WPA2 and newer) can carry PMF
	case strings.Contains(b.rsnCaps, "MFP-required"):
		ap.PMF = model.PMFRequired
	case strings.Contains(b.rsnCaps, "MFP-capable"):
		ap.PMF = model.PMFOptional
	default:
		ap.PMF = model.PMFNone
	}
	return ap
}

// security names the network's security the way people know it.
func (b *iwBSS) security() string {
	suites := strings.Fields(b.auth)
	has := func(name string) bool {
		for _, s := range suites {
			if s == name || strings.HasSuffix(s, "/"+name) {
				return true
			}
		}
		return false
	}
	switch {
	case b.rsn && has("OWE"):
		return "Enhanced Open"
	case b.rsn && (has("802.1X") || strings.Contains(b.auth, "802.1X")):
		return "WPA2 Enterprise"
	case b.rsn && has("SAE") && has("PSK"):
		return "WPA2/WPA3 Personal"
	case b.rsn && has("SAE"):
		return "WPA3 Personal"
	case b.rsn && b.wpa:
		return "WPA/WPA2 Personal"
	case b.rsn:
		return "WPA2 Personal"
	case b.wpa:
		return "WPA Personal"
	case b.privacy:
		return "WEP"
	default:
		return "Open"
	}
}

// bssidFrom reads the MAC out of a line like "BSS aa:bb:cc:dd:ee:ff(on wlan0) -- associated".
func bssidFrom(line string) string {
	s := strings.TrimPrefix(line, "BSS ")
	if i := strings.IndexAny(s, "( "); i >= 0 {
		s = s[:i]
	}
	return strings.ToLower(s)
}

// unescapeSSID turns iw's \xNN escapes back into bytes. A hidden network's
// name is empty or all zero bytes, both give "".
func unescapeSSID(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			if v, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	out := b.String()
	if strings.Trim(out, "\x00") == "" {
		return ""
	}
	return out
}
