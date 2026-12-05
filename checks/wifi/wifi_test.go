// Tests every Wi-Fi check on access points that should and shouldn't match.

package wifi

import (
	"strings"
	"testing"

	"github.com/nuqs-org/nuqs/internal/model"
)

func ap(security string, pmf model.PMF, inferred bool) model.AccessPoint {
	return model.AccessPoint{SSID: "Home", BSSID: "aa:bb:cc:dd:ee:01", Security: security, PMF: pmf, Inferred: inferred}
}

func TestChecks(t *testing.T) {
	cases := []struct {
		name string
		ap   model.AccessPoint
		hits []string // IDs of the checks that should fire
	}{
		{"open", ap("Open", model.PMFNone, false), []string{"wifi-open"}},
		{"wep", ap("WEP", model.PMFNone, false), []string{"wifi-wep"}},
		{"wpa2 no pmf", ap("WPA2 Personal", model.PMFNone, false), []string{"wifi-no-pmf"}},
		{"wpa no pmf", ap("WPA Personal", model.PMFNone, false), []string{"wifi-no-pmf"}},
		{"mixed", ap("WPA2/WPA3 Personal", model.PMFOptional, false), []string{"wifi-pmf-optional"}},
		{"wpa2 with pmf optional", ap("WPA2 Personal", model.PMFOptional, false), []string{"wifi-pmf-optional"}},
		{"wpa3", ap("WPA3 Personal", model.PMFRequired, false), nil},
		{"owe", ap("Enhanced Open", model.PMFRequired, false), nil},
		{"unknown", ap("Unknown (x)", model.PMFUnknown, true), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, c := range All() {
				if r := c.Run(tc.ap); r != nil {
					got = append(got, c.Info().ID)
					if r.Confidence != model.Confirmed {
						t.Errorf("%s: confidence %q, want confirmed for a beacon read", c.Info().ID, r.Confidence)
					}
					if r.Evidence == "" {
						t.Errorf("%s: no evidence", c.Info().ID)
					}
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.hits, ",") {
				t.Errorf("fired %v, want %v", got, tc.hits)
			}
		})
	}
}

// When the PMF comes from the security type only, findings say so.
func TestInferred(t *testing.T) {
	r := NoPMF{}.Run(ap("WPA2 Personal", model.PMFNone, true))
	if r == nil || r.Confidence != model.Inferred {
		t.Fatalf("got %+v, want an inferred finding", r)
	}
	if !strings.Contains(r.Evidence, "can't read the beacon") {
		t.Errorf("evidence %q doesn't say it's from the security type", r.Evidence)
	}
	if r := (PMFOptional{}).Run(ap("WPA2/WPA3 Personal", model.PMFOptional, true)); r == nil || !strings.Contains(r.Evidence, "mixed mode") {
		t.Errorf("got %+v, want mixed mode evidence", r)
	}
}

func TestAllReturnsFreshSlice(t *testing.T) {
	a := All()
	a[0] = nil
	if All()[0] == nil {
		t.Error("All() shares its slice between callers")
	}
}
