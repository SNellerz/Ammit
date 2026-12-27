package baseline

import (
	"testing"
	"time"

	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestFingerprintIgnoresMapOrder(t *testing.T) {
	finding := FindingFingerprint{
		ID: "AMMIT-MOUNT-001", Severity: scan.SeverityHigh, Status: scan.StatusFail,
		Evidence: map[string]any{"source": "/socket", "rw": true},
	}
	one := Fingerprint(snapshot.SourceDocker, "api", finding)
	two := Fingerprint(snapshot.SourceDocker, "/api", FindingFingerprint{
		ID: finding.ID, Severity: finding.Severity, Status: finding.Status,
		Evidence: map[string]any{"rw": true, "source": "/socket"},
	})
	if one != two {
		t.Fatalf("stable evidence fingerprint changed: %s != %s", one, two)
	}
}

func TestCompareDoesNotTreatUnknownOrSuppressionAsNew(t *testing.T) {
	before := Capture(report.AuditReport{
		Name: "api", Source: snapshot.SourceDocker,
		Findings: []report.FindingRow{},
	}, time.Now())
	after := before
	after.Findings = []FindingFingerprint{
		{ID: "AMMIT-PRIV-001", Fingerprint: "unknown", Status: scan.StatusUnknown},
		{ID: "AMMIT-MOUNT-001", Fingerprint: "suppressed", Status: scan.StatusSuppressed, Suppressed: true},
	}
	diff := Compare(before, after)
	if len(diff.New) != 0 {
		t.Fatalf("unknown/suppressed finding treated as new: %+v", diff.New)
	}
}

func TestCompareDetectsChangedAndResolved(t *testing.T) {
	before := Baseline{Findings: []FindingFingerprint{
		{ID: "A", Fingerprint: "a", Status: scan.StatusFail},
		{ID: "B", Fingerprint: "b", Status: scan.StatusFail},
	}}
	after := Baseline{Findings: []FindingFingerprint{
		{ID: "A", Fingerprint: "changed", Status: scan.StatusFail},
	}}
	diff := Compare(before, after)
	if len(diff.Changed) != 1 || diff.Changed[0].ID != "A" {
		t.Fatalf("changed findings: %+v", diff.Changed)
	}
	if len(diff.Resolved) != 1 || diff.Resolved[0].ID != "B" {
		t.Fatalf("resolved findings: %+v", diff.Resolved)
	}
}
