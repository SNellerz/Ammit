// Package baseline provides stable audit fingerprints and deterministic
// comparisons without treating policy suppression as remediation.
package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

const Version = 1

type Baseline struct {
	SchemaVersion int                  `json:"schema_version"`
	CreatedAt     time.Time            `json:"created_at"`
	Target        TargetIdentity       `json:"target"`
	Ruleset       string               `json:"ruleset"`
	Coverage      snapshot.Coverage    `json:"coverage"`
	Findings      []FindingFingerprint `json:"findings"`
	CVEStatus     string               `json:"cve_status,omitempty"`
}

type TargetIdentity struct {
	Source snapshot.SourceKind `json:"source"`
	Name   string              `json:"name"`
	Image  string              `json:"image,omitempty"`
}

type FindingFingerprint struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Severity    scan.Severity  `json:"severity"`
	Status      scan.Status    `json:"status"`
	Detail      string         `json:"detail,omitempty"`
	Evidence    map[string]any `json:"evidence,omitempty"`
	Fingerprint string         `json:"fingerprint"`
	Suppressed  bool           `json:"suppressed,omitempty"`
}

type Diff struct {
	TargetChanged bool            `json:"target_changed"`
	New           []FindingChange `json:"new"`
	Resolved      []FindingChange `json:"resolved"`
	Changed       []FindingChange `json:"changed"`
	Unchanged     []FindingChange `json:"unchanged"`
	Coverage      CoverageChange  `json:"coverage"`
}

type FindingChange struct {
	ID     string              `json:"id"`
	Before *FindingFingerprint `json:"before,omitempty"`
	After  *FindingFingerprint `json:"after,omitempty"`
}

type CoverageChange struct {
	Before  snapshot.CoverageState `json:"before"`
	After   snapshot.CoverageState `json:"after"`
	Changed bool                   `json:"changed"`
}

func Capture(audit report.AuditReport, now time.Time) Baseline {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rows := audit.AllFindings
	if rows == nil {
		rows = audit.Findings
	}
	findings := make([]FindingFingerprint, 0, len(rows))
	for _, row := range rows {
		severity := scan.NormalizeSeverity(row.Severity)
		item := FindingFingerprint{
			ID: row.ID, Name: row.Name, Severity: severity, Status: row.Status,
			Detail: row.Detail, Evidence: canonicalEvidence(row.Evidence),
			Suppressed: row.Status == scan.StatusSuppressed,
		}
		item.Fingerprint = Fingerprint(audit.Source, audit.Name, item)
		findings = append(findings, item)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].ID != findings[j].ID {
			return findings[i].ID < findings[j].ID
		}
		return findings[i].Fingerprint < findings[j].Fingerprint
	})
	return Baseline{
		SchemaVersion: Version, CreatedAt: now.UTC(),
		Target:  TargetIdentity{Source: audit.Source, Name: audit.Name, Image: audit.Image},
		Ruleset: audit.Ruleset, Coverage: audit.Coverage, Findings: findings,
		CVEStatus: audit.CVEStatus,
	}
}

func Fingerprint(source snapshot.SourceKind, target string, finding FindingFingerprint) string {
	payload := struct {
		Source   snapshot.SourceKind `json:"source"`
		Target   string              `json:"target"`
		ID       string              `json:"id"`
		Severity scan.Severity       `json:"severity"`
		Status   scan.Status         `json:"status"`
		Evidence map[string]any      `json:"evidence,omitempty"`
	}{source, normalizeTarget(target), finding.ID, finding.Severity, finding.Status, canonicalEvidence(finding.Evidence)}
	encoded, _ := json.Marshal(payload)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func Compare(before, after Baseline) Diff {
	targetChanged := before.Target.Source != after.Target.Source ||
		normalizeTarget(before.Target.Name) != normalizeTarget(after.Target.Name) ||
		before.Target.Image != after.Target.Image
	beforeByID := groupFindings(before.Findings)
	afterByID := groupFindings(after.Findings)
	ids := make([]string, 0, len(beforeByID)+len(afterByID))
	for id := range beforeByID {
		ids = append(ids, id)
	}
	for id := range afterByID {
		if _, ok := beforeByID[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	diff := Diff{
		TargetChanged: targetChanged,
		Coverage: CoverageChange{
			Before: before.Coverage.Overall, After: after.Coverage.Overall,
			Changed: before.Coverage.Overall != after.Coverage.Overall,
		},
	}
	for _, id := range ids {
		compareRule(&diff, id, beforeByID[id], afterByID[id], after.CVEStatus)
	}
	return diff
}

// compareRule classifies the findings of one rule. A rule can report several
// findings, such as one per added capability, so they are paired by identity.
func compareRule(diff *Diff, id string, before, after []FindingFingerprint, afterCVEStatus string) {
	pairs := make([]*FindingFingerprint, len(before))
	used := make([]bool, len(after))
	// Exact matches first, so that findings sharing an identity pair up stably.
	for _, same := range []func(a, b FindingFingerprint) bool{
		func(a, b FindingFingerprint) bool { return a.Fingerprint == b.Fingerprint },
		func(a, b FindingFingerprint) bool { return identity(a) == identity(b) },
	} {
		for i := range before {
			for j := range after {
				if pairs[i] == nil && !used[j] && same(before[i], after[j]) {
					pairs[i], used[j] = copyFinding(&after[j]), true
				}
			}
		}
	}

	var unknown *FindingFingerprint
	for i := range after {
		if after[i].Status == scan.StatusUnknown {
			unknown = copyFinding(&after[i])
		}
	}
	for i := range before {
		previous, current := copyFinding(&before[i]), pairs[i]
		change := FindingChange{ID: id, Before: previous, After: current}
		switch {
		case current == nil && (previous.Status == scan.StatusPass || previous.Status == scan.StatusUnknown):
			// Never was a problem, so its absence resolves nothing.
		case current == nil && (unknown != nil || strings.HasPrefix(id, "AMMIT-CVE-") && afterCVEStatus != "ok"):
			// The later audit could not look, so it cannot report a fix.
			change.After = unknown
			diff.Changed = append(diff.Changed, change)
		case current == nil:
			diff.Resolved = append(diff.Resolved, change)
		case previous.Fingerprint == current.Fingerprint:
			diff.Unchanged = append(diff.Unchanged, change)
		case current.Status == scan.StatusPass && previous.Status != scan.StatusPass && previous.Status != scan.StatusUnknown:
			diff.Resolved = append(diff.Resolved, change)
		case previous.Status == scan.StatusPass && active(current):
			diff.New = append(diff.New, change)
		default:
			diff.Changed = append(diff.Changed, change)
		}
	}
	for j := range after {
		if !used[j] && active(&after[j]) {
			diff.New = append(diff.New, FindingChange{ID: id, After: copyFinding(&after[j])})
		}
	}
}

// identityKeys are the evidence fields that tell apart several findings of the
// same rule. Values that drift between runs, such as ages, versions or
// severity, are deliberately left out.
var identityKeys = []string{
	"available_runtime", "capability", "container_port", "destination",
	"finding_id", "host_ip", "host_port", "key", "mapping", "misconfiguration_id",
	"namespace", "package", "package_path", "path_in_container", "path_on_host",
	"rule_id", "source", "target", "vulnerability_id",
}

// Trivy names an operating system target after the image, for example
// "sha256:abc (alpine 3.20.1)", which changes on every rebuild.
var osTarget = regexp.MustCompile(` \([a-z]+ [^()]*\)$`)

func identity(finding FindingFingerprint) string {
	parts := map[string]any{}
	for _, key := range identityKeys {
		value, ok := finding.Evidence[key]
		if !ok {
			continue
		}
		if text, isText := value.(string); isText && key == "target" && osTarget.MatchString(text) {
			continue
		}
		parts[key] = value
	}
	encoded, _ := json.Marshal(parts)
	return string(encoded)
}

func active(finding *FindingFingerprint) bool {
	return finding != nil && finding.Status != scan.StatusPass &&
		finding.Status != scan.StatusSuppressed && finding.Status != scan.StatusUnknown
}

func Save(path string, value Baseline) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o600)
}

func Load(path string) (Baseline, error) {
	file, err := os.Open(path)
	if err != nil {
		return Baseline{}, fmt.Errorf("open baseline %q: %w", path, err)
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	var value Baseline
	if err := decoder.Decode(&value); err != nil {
		return Baseline{}, fmt.Errorf("parse baseline %q: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return Baseline{}, errors.New("multiple baseline JSON values")
		}
		return Baseline{}, fmt.Errorf("parse baseline %q: %w", path, err)
	}
	if value.SchemaVersion != Version {
		return Baseline{}, fmt.Errorf("baseline schema_version must be %d", Version)
	}
	return value, nil
}

func groupFindings(values []FindingFingerprint) map[string][]FindingFingerprint {
	out := make(map[string][]FindingFingerprint, len(values))
	for _, item := range values {
		out[item.ID] = append(out[item.ID], item)
	}
	for _, items := range out {
		sort.SliceStable(items, func(i, j int) bool { return items[i].Fingerprint < items[j].Fingerprint })
	}
	return out
}

func copyFinding(value *FindingFingerprint) *FindingFingerprint {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func normalizeTarget(value string) string {
	return strings.TrimSpace(strings.TrimPrefix(value, "/"))
}

func canonicalEvidence(value map[string]any) map[string]any {
	if value == nil {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		return map[string]any{}
	}
	var out map[string]any
	if json.Unmarshal(data, &out) != nil {
		return map[string]any{}
	}
	return out
}
