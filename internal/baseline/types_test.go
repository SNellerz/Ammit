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

func TestCompareMatchesFindingsByIdentity(t *testing.T) {
	audit := func(rows ...report.FindingRow) Baseline {
		return Capture(report.AuditReport{Name: "api", Findings: rows}, time.Now())
	}
	capability := func(name string) report.FindingRow {
		return report.FindingRow{ID: "AMMIT-CAP-002", Severity: "HIGH", Status: scan.StatusFail,
			Evidence: map[string]any{"capability": name}}
	}
	privileged := func(status scan.Status) report.FindingRow {
		return report.FindingRow{ID: "AMMIT-PRIV-001", Severity: "CRITICAL", Status: status}
	}

	diff := Compare(audit(capability("SYS_ADMIN")), audit(capability("SYS_ADMIN"), capability("BPF")))
	if len(diff.New) != 1 || len(diff.Unchanged) != 1 || len(diff.Changed) != 0 {
		t.Fatalf("added capability: %+v", diff)
	}
	diff = Compare(audit(privileged(scan.StatusFail)), audit(privileged(scan.StatusPass)))
	if len(diff.Resolved) != 1 || len(diff.Changed) != 0 {
		t.Fatalf("fail to pass: %+v", diff)
	}
	diff = Compare(audit(capability("BPF")), audit(report.FindingRow{ID: "AMMIT-CAP-002", Status: scan.StatusUnknown}))
	if len(diff.Changed) != 1 || len(diff.Resolved) != 0 {
		t.Fatalf("unevaluated rule reported as resolved: %+v", diff)
	}
	cve := report.FindingRow{ID: "AMMIT-CVE-001", Severity: "HIGH", Status: scan.StatusFail}
	diff = Compare(audit(cve), audit())
	if len(diff.Changed) != 1 || len(diff.Resolved) != 0 {
		t.Fatalf("CVE reported as resolved without a CVE scan: %+v", diff)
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
