// Package remediation converts audit findings into source-aware, verifiable
// remediation plans without executing mutations.
package remediation

import (
	"fmt"
	"sort"

	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

type Plan struct {
	Target       string              `json:"target"`
	Source       snapshot.SourceKind `json:"source"`
	FindingID    string              `json:"finding_id"`
	Summary      string              `json:"summary"`
	Changes      []Change            `json:"changes"`
	Verification []VerificationStep  `json:"verification"`
	Risks        []string            `json:"risks,omitempty"`
}

type Change struct {
	Target string `json:"target"`
	Before string `json:"before,omitempty"`
	After  string `json:"after"`
}

type VerificationStep struct {
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
}

func ForFinding(audit report.AuditReport, id string) (Plan, error) {
	var finding *report.FindingRow
	for i := range audit.Findings {
		if audit.Findings[i].ID == id {
			finding = &audit.Findings[i]
			break
		}
	}
	if finding == nil {
		return Plan{}, fmt.Errorf("finding %q is not present in the audit", id)
	}
	if finding.Status == scan.StatusUnknown {
		return Plan{}, fmt.Errorf("finding %q is unknown and cannot be safely remediated", id)
	}
	plan := Plan{
		Target: audit.Target, Source: audit.Source, FindingID: finding.ID,
		Summary: finding.Detail,
		Verification: []VerificationStep{{
			Tool:      "verify-remediation",
			Arguments: map[string]any{"target": audit.Target, "finding_id": finding.ID},
		}},
	}
	after := ""
	if finding.Remediation != nil {
		after = finding.Remediation.Text
		switch audit.Source {
		case snapshot.SourceDocker:
			after = firstNonEmpty(finding.Remediation.DockerRun, finding.Remediation.Text)
		case snapshot.SourceCompose:
			after = firstNonEmpty(finding.Remediation.Compose, finding.Remediation.Text)
		}
	}
	plan.Changes = []Change{{
		Target: sourceTarget(audit.Source), Before: finding.Detail, After: after,
	}}
	plan.Risks = risksFor(finding.ID)
	return plan, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func sourceTarget(source snapshot.SourceKind) string {
	switch source {
	case snapshot.SourceDocker:
		return "Docker container configuration"
	case snapshot.SourcePodman:
		return "Podman container configuration"
	case snapshot.SourceOCI:
		return "OCI image/configuration build source"
	case snapshot.SourceCompose:
		return "Compose service declaration"
	case snapshot.SourceContainerd:
		return "CRI workload configuration"
	case snapshot.SourceKubernetes:
		return "Kubernetes pod security context"
	default:
		return "workload configuration"
	}
}

func risksFor(id string) []string {
	risks := []string{}
	switch id {
	case "AMMIT-PRIV-001":
		risks = append(risks, "Removing privileged mode can break access to host devices or required kernel operations.")
	case "AMMIT-USER-001":
		risks = append(risks, "A non-root UID must own or be granted access to required files and ports.")
	case "AMMIT-MOUNT-001", "AMMIT-DEV-001":
		risks = append(risks, "The workload may require a narrower replacement mount or device mapping.")
	}
	sort.Strings(risks)
	return risks
}

type Verification string

const (
	VerificationRemediated    Verification = "remediated"
	VerificationNotRemediated Verification = "not_remediated"
	VerificationNotVerifiable Verification = "not_verifiable"
	VerificationTargetChanged Verification = "target_changed"
	VerificationError         Verification = "error"
)

type VerificationReport struct {
	Target    string              `json:"target"`
	Source    snapshot.SourceKind `json:"source"`
	FindingID string              `json:"finding_id"`
	Outcome   Verification        `json:"outcome" jsonschema:"enum=remediated|not_remediated|not_verifiable|target_changed|error"`
	Detail    string              `json:"detail"`
}

// Verify reports whether findingID is gone from the later audit. The later audit
// must not be filtered by severity, or hidden findings would count as fixed.
func Verify(before report.AuditReport, after report.AuditReport, findingID string) VerificationReport {
	report := VerificationReport{
		Target: after.Target, Source: after.Source, FindingID: findingID,
	}
	if before.Source != after.Source || before.Name != after.Name {
		report.Outcome = VerificationTargetChanged
		report.Detail = "the audited target changed between baseline and verification"
		return report
	}
	if findByID(before, findingID) == nil {
		report.Outcome = VerificationError
		report.Detail = "finding was not present in the baseline audit"
		return report
	}
	current := findByID(after, findingID)
	passed, unknown := false, false
	for _, finding := range current {
		switch finding.Status {
		case scan.StatusPass:
			passed = true
		case scan.StatusUnknown:
			unknown = true
		default:
			report.Outcome = VerificationNotRemediated
			report.Detail = "the finding remains active after remediation"
			return report
		}
	}
	// Many rules report nothing when they pass, so an absent finding only means
	// fixed for a registered rule, which every audit evaluates or marks unknown.
	// CVE and policy findings come from optional steps that may not have run.
	_, registered := scan.Lookup(findingID)
	switch {
	case unknown:
		report.Outcome = VerificationNotVerifiable
		report.Detail = "the rule cannot be evaluated with the current evidence"
	case passed || registered:
		report.Outcome = VerificationRemediated
		report.Detail = "the finding no longer fails and the rule was evaluated"
	default:
		report.Outcome = VerificationNotVerifiable
		report.Detail = "the finding is missing and the verification audit cannot show that it was checked"
	}
	return report
}

func findByID(audit report.AuditReport, id string) []report.FindingRow {
	var found []report.FindingRow
	for _, finding := range audit.Findings {
		if finding.ID == id {
			found = append(found, finding)
		}
	}
	return found
}
