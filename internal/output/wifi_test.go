// Tests how Wi-Fi findings show in diffs and timelines.

package output

import (
	"bytes"
	"strings"
	"testing"

	"github.com/nuqs-org/nuqs/internal/diff"
	"github.com/nuqs-org/nuqs/internal/model"
)

func TestWiFiInDiffAndTimeline(t *testing.T) {
	f := model.Finding{ID: "wifi-no-pmf|02:00:00:00:00:01|0/wifi", CheckID: "wifi-no-pmf", Title: "No PMF", Severity: model.Medium, Host: "02:00:00:00:00:01", Protocol: "wifi"}
	var b bytes.Buffer
	if err := DiffText(&b, diff.Result{Fixed: []diff.Item{{Finding: f, Reason: diff.CheckPassed}}}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "02:00:00:00:00:01  wifi") || strings.Contains(b.String(), "0/wifi") {
		t.Errorf("diff:\n%s", b.String())
	}
	b.Reset()
	if err := TimelineText(&b, diff.Timeline{FindingID: f.ID, CheckID: f.CheckID, Title: f.Title, Severity: f.Severity, Host: f.Host, Protocol: "wifi"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "on 02:00:00:00:00:01 (Wi-Fi network)") {
		t.Errorf("timeline:\n%s", b.String())
	}
}
