// Package wifi holds the checks that run on Wi-Fi access points instead of on
// a host's services. They only read what a Wi-Fi scan heard in the access
// point's beacons, so they send nothing to the network.
package wifi

import (
	"fmt"
	"strings"

	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/model"
)

// Check is a check on one access point. Run returns nil when it's fine.
type Check interface {
	Info() check.Info
	Run(ap model.AccessPoint) *check.Result
}

// All returns a fresh list of every Wi-Fi check.
func All() []Check {
	return []Check{Open{}, WEP{}, NoPMF{}, PMFOptional{}}
}

var pmfRefs = []check.Reference{
	{Title: "Wi-Fi Alliance: WPA3 and Protected Management Frames", URL: "https://www.wi-fi.org/discover-wi-fi/security"},
	{Title: "IEEE 802.11w (Protected Management Frames)", URL: "https://en.wikipedia.org/wiki/IEEE_802.11w-2009"},
	{Title: "MITRE ATT&CK T1498: Network Denial of Service", URL: "https://attack.mitre.org/techniques/T1498/"},
}

const pmfFix = "Turn on WPA3, or set Protected Management Frames (also called 802.11w or PMF) to Required in the router's wireless security settings. If some old devices can't join with it required, use WPA2/WPA3 mixed mode, which protects every device that supports it."

// confidence is Inferred when the scan only saw the security type.
func confidence(ap model.AccessPoint) model.Confidence {
	if ap.Inferred {
		return model.Inferred
	}
	return model.Confirmed
}

// seen says where the facts came from, for the evidence.
func seen(ap model.AccessPoint) string {
	if ap.Inferred {
		return fmt.Sprintf("the system reports the security as %s (Nuqs can't read the beacon's PMF bits on this system, so this comes from the security type)", ap.Security)
	}
	return fmt.Sprintf("the beacon says %s", ap.Security)
}

// Open finds networks with no encryption at all.
type Open struct{}

// Info describes the check.
func (Open) Info() check.Info {
	return check.Info{
		ID:          "wifi-open",
		Title:       "Wi-Fi network with no encryption",
		Description: "Anyone nearby can join this network and read what devices send over it.\nWithout encryption every website visit, login to an old service and file share crosses the air in the clear, and there's no protection against fake deauthenticate frames either.",
		Severity:    model.High,
		Fix:         "Set the network to WPA3 Personal, or WPA2/WPA3 mixed mode if older devices need to join, with a long passphrase. For a guest network that must stay open, use Enhanced Open (OWE) so traffic is still encrypted.",
		References: []check.Reference{
			{Title: "Wi-Fi Alliance: Wi-Fi security", URL: "https://www.wi-fi.org/discover-wi-fi/security"},
			{Title: "CWE-319: Cleartext Transmission of Sensitive Information", URL: "https://cwe.mitre.org/data/definitions/319.html"},
		},
	}
}

// Run flags open networks.
func (Open) Run(ap model.AccessPoint) *check.Result {
	if ap.Security != "Open" {
		return nil
	}
	return &check.Result{Evidence: seen(ap) + ", no encryption", Confidence: confidence(ap)}
}

// WEP finds networks still on WEP, which can be cracked in minutes.
type WEP struct{}

// Info describes the check.
func (WEP) Info() check.Info {
	return check.Info{
		ID:          "wifi-wep",
		Title:       "Wi-Fi network uses WEP",
		Description: "WEP was broken in 2001. Its key can be recovered in minutes from captured traffic.\nOnce someone has the key they can join the network and read everything on it.",
		Severity:    model.Critical,
		Fix:         "Switch the network to WPA3 Personal, or WPA2/WPA3 mixed mode, with a new long passphrase. Replace any device that only supports WEP.",
		References: []check.Reference{
			{Title: "Wi-Fi Alliance: Wi-Fi security", URL: "https://www.wi-fi.org/discover-wi-fi/security"},
			{Title: "CWE-327: Use of a Broken or Risky Cryptographic Algorithm", URL: "https://cwe.mitre.org/data/definitions/327.html"},
		},
	}
}

// Run flags WEP networks.
func (WEP) Run(ap model.AccessPoint) *check.Result {
	if ap.Security != "WEP" {
		return nil
	}
	return &check.Result{Evidence: seen(ap), Confidence: confidence(ap)}
}

// NoPMF finds encrypted networks without Protected Management Frames, whose
// clients anyone nearby can kick off.
type NoPMF struct{}

// Info describes the check.
func (NoPMF) Info() check.Info {
	return check.Info{
		ID:          "wifi-no-pmf",
		Title:       "Wi-Fi clients can be disconnected by anyone nearby (no PMF)",
		Description: "This network doesn't protect its management frames, so anyone in range can send fake deauthenticate frames and knock every device off it.\nThe devices reconnect, and an attacker can capture that reconnect to try to crack the passphrase offline, or keep sending the frames to jam the network.",
		Severity:    model.Medium,
		Fix:         pmfFix,
		References:  pmfRefs,
	}
}

// Run flags WPA and WPA2 networks with no PMF. Open and WEP networks have
// their own, worse findings.
func (NoPMF) Run(ap model.AccessPoint) *check.Result {
	if ap.PMF != model.PMFNone || ap.Security == "Open" || ap.Security == "WEP" {
		return nil
	}
	return &check.Result{Evidence: seen(ap) + ", which doesn't protect management frames, so deauthentication is possible", Confidence: confidence(ap)}
}

// PMFOptional finds networks where PMF is on but not required, so older
// devices that don't support it can still be kicked off.
type PMFOptional struct{}

// Info describes the check.
func (PMFOptional) Info() check.Info {
	return check.Info{
		ID:          "wifi-pmf-optional",
		Title:       "Wi-Fi PMF is optional, older clients can be disconnected",
		Description: "This network protects management frames only for devices that ask for it.\nNewer devices are safe from fake deauthenticate frames, but older ones that join without PMF can still be knocked off and their reconnect captured.",
		Severity:    model.Low,
		Fix:         "Once every device supports it, set Protected Management Frames to Required, or switch to WPA3 only. Until then, mixed mode is the right setting.",
		References:  pmfRefs,
	}
}

// Run flags networks where PMF is optional.
func (PMFOptional) Run(ap model.AccessPoint) *check.Result {
	if ap.PMF != model.PMFOptional {
		return nil
	}
	evidence := seen(ap) + ", PMF optional"
	if strings.Contains(ap.Security, "WPA2/WPA3") {
		evidence = seen(ap) + ", mixed mode, so PMF is optional"
	}
	return &check.Result{Evidence: evidence, Confidence: confidence(ap)}
}
