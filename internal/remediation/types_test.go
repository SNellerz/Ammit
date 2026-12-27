package remediation

import (
	"testing"

	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestVerifyDistinguishesUnknownFromRemediated(t *testing.T) {
	before := report.AuditReport{
		Name: "api", Source: snapshot.SourceDocker,
		Findings: []report.FindingRow{{ID: "AMMIT-PRIV-001", Status: scan.StatusFail}},
	}
	unknown := report.AuditReport{
		Name: "api", Source: snapshot.SourceDocker,
		Findings: []report.FindingRow{{ID: "AMMIT-PRIV-001", Status: scan.StatusUnknown}},
	}
	if got := Verify(before, unknown, "AMMIT-PRIV-001").Outcome; got != VerificationNotVerifiable {
		t.Fatalf("unknown verification outcome = %s", got)
	}
	pass := report.AuditReport{
		Name: "api", Source: snapshot.SourceDocker,
		Findings: []report.FindingRow{{ID: "AMMIT-PRIV-001", Status: scan.StatusPass}},
	}
	if got := Verify(before, pass, "AMMIT-PRIV-001").Outcome; got != VerificationRemediated {
		t.Fatalf("pass verification outcome = %s", got)
	}
}

func TestVerifyTreatsAbsenceByWhetherTheCheckRan(t *testing.T) {
	outcome := func(id string) Verification {
		audit := report.AuditReport{Name: "api", Findings: []report.FindingRow{{ID: id, Status: scan.StatusFail}}}
		return Verify(audit, report.AuditReport{Name: "api"}, id).Outcome
	}
	// Registered rules report nothing when clean; a CVE scan may not have run.
	if got := outcome("AMMIT-NET-001"); got != VerificationRemediated {
		t.Errorf("absent rule finding = %s", got)
	}
	if got := outcome("AMMIT-CVE-001"); got != VerificationNotVerifiable {
		t.Errorf("absent CVE finding = %s", got)
	}
}

func TestPlanRejectsUnknownFinding(t *testing.T) {
	audit := report.AuditReport{
		Findings: []report.FindingRow{{ID: "AMMIT-PRIV-001", Status: scan.StatusUnknown}},
	}
	if _, err := ForFinding(audit, "AMMIT-PRIV-001"); err == nil {
		t.Fatal("unknown finding produced remediation plan")
	}
}
