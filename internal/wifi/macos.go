// Reads Wi-Fi networks on macOS from system_profiler, which only gives the
// security type, so PMF is worked out from it and marked inferred.

package wifi

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/nuqs-org/nuqs/internal/model"
)

// spNetwork is one network in system_profiler's JSON.
type spNetwork struct {
	Name     string          `json:"_name"`
	Channel  json.RawMessage `json:"spairport_network_channel"` // "161 (5GHz, 80MHz)" or a number
	Security string          `json:"spairport_security_mode"`
	Signal   string          `json:"spairport_signal_noise"` // "-46 dBm / -94 dBm", only for the current network
}

type spReport struct {
	Data []struct {
		Interfaces []struct {
			Current *spNetwork  `json:"spairport_current_network_information"`
			Others  []spNetwork `json:"spairport_airport_other_local_wireless_networks"`
		} `json:"spairport_airport_interfaces"`
	} `json:"SPAirPortDataType"`
}

func scanMac(ctx context.Context, r Runner) (Result, error) {
	out, err := r.Run(ctx, "system_profiler", "SPAirPortDataType", "-json")
	if err != nil {
		return Result{}, err
	}
	return parseSystemProfiler(out)
}

func parseSystemProfiler(out []byte) (Result, error) {
	var rep spReport
	if err := json.Unmarshal(out, &rep); err != nil {
		return Result{}, fmt.Errorf("reading system_profiler output: %w", err)
	}
	var res Result
	found := false
	for _, d := range rep.Data {
		for _, itf := range d.Interfaces {
			if itf.Current == nil && itf.Others == nil {
				continue // not a Wi-Fi card, like the AWDL interface
			}
			found = true
			if itf.Current != nil && itf.Current.Name != "" {
				res.Connected = itf.Current.Name
				ap := itf.Current.accessPoint()
				ap.Connected = true
				res.APs = append(res.APs, ap)
			}
			for _, n := range itf.Others {
				res.APs = append(res.APs, n.accessPoint())
			}
		}
	}
	if !found {
		return Result{}, ErrNoInterface
	}
	if res.Connected == Redacted {
		res.Note = "macOS hides network names from command-line tools, so only the band this computer is on was checked, not your router's other band. Scan from Linux to see every name and band."
	}
	return res, nil
}

func (n spNetwork) accessPoint() model.AccessPoint {
	security, pmf := macSecurity(n.Security)
	ap := model.AccessPoint{SSID: n.Name, Security: security, PMF: pmf, Inferred: true}
	var ch string
	if json.Unmarshal(n.Channel, &ch) != nil {
		ch = string(n.Channel) // a plain number
	}
	ap.Channel, _ = strconv.Atoi(strings.Fields(ch + " ")[0])
	ap.Band = macBand(ch, ap.Channel)
	if f := strings.Fields(n.Signal); len(f) > 0 {
		ap.Signal, _ = strconv.Atoi(f[0])
	}
	return ap
}

// macBand reads the band from a channel like "161 (5GHz, 80MHz)", where
// macOS writes 2.4 GHz as "2GHz". A plain number is placed by the channel,
// 1 to 14 is 2.4 GHz and higher ones 5 GHz.
func macBand(ch string, n int) string {
	switch {
	case strings.Contains(ch, "(2GHz"):
		return "2.4 GHz"
	case strings.Contains(ch, "(5GHz"):
		return "5 GHz"
	case strings.Contains(ch, "(6GHz"):
		return "6 GHz"
	case n >= 1 && n <= 14:
		return "2.4 GHz"
	case n > 14:
		return "5 GHz"
	}
	return ""
}

// macSecurity turns a mode like "spairport_security_mode_wpa2_personal"
// into a name, and the PMF that security type has. WPA3 always requires
// PMF. Older types don't require it, so they count as having none.
func macSecurity(mode string) (string, model.PMF) {
	m := strings.TrimPrefix(mode, "spairport_security_mode_")
	kind := "Personal"
	if strings.Contains(m, "enterprise") {
		kind = "Enterprise"
	}
	switch {
	case m == "none":
		return "Open", model.PMFNone
	case strings.HasPrefix(m, "owe"):
		return "Enhanced Open", model.PMFRequired
	case strings.HasPrefix(m, "wep"):
		return "WEP", model.PMFNone
	case strings.HasPrefix(m, "wpa3") && strings.Contains(m, "transition"):
		return "WPA2/WPA3 " + kind, model.PMFOptional
	case strings.HasPrefix(m, "wpa3"):
		return "WPA3 " + kind, model.PMFRequired
	case strings.HasPrefix(m, "wpa2") && strings.Contains(m, "mixed"):
		return "WPA/WPA2 " + kind, model.PMFNone
	case strings.HasPrefix(m, "wpa2"):
		return "WPA2 " + kind, model.PMFNone
	case strings.HasPrefix(m, "wpa"):
		return "WPA " + kind, model.PMFNone
	}
	return "Unknown (" + m + ")", model.PMFUnknown
}
