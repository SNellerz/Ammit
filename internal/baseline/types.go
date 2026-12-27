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
	findings := make([]FindingFingerprint, 0, len(audit.Findings))
	for _, row := range audit.Findings {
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
	beforeByID := indexFindings(before.Findings)
	afterByID := indexFindings(after.Findings)
	ids := make([]string, 0, len(beforeByID)+len(afterByID))
	seen := map[string]bool{}
	for id := range beforeByID {
		seen[id] = true
		ids = append(ids, id)
	}
	for id := range afterByID {
		if !seen[id] {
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
		previous := copyFinding(beforeByID[id])
		current := copyFinding(afterByID[id])
		switch {
		case previous == nil:
			if active(current) {
				diff.New = append(diff.New, FindingChange{ID: id, After: current})
			}
		case current == nil:
			diff.Resolved = append(diff.Resolved, FindingChange{ID: id, Before: previous})
		case previous.Fingerprint == current.Fingerprint:
			diff.Unchanged = append(diff.Unchanged, FindingChange{ID: id, Before: previous, After: current})
		default:
			diff.Changed = append(diff.Changed, FindingChange{ID: id, Before: previous, After: current})
		}
	}
	return diff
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

func indexFindings(values []FindingFingerprint) map[string]*FindingFingerprint {
	out := make(map[string]*FindingFingerprint, len(values))
	for i := range values {
		item := &values[i]
		previous, ok := out[item.ID]
		if !ok || item.Fingerprint > previous.Fingerprint {
			out[item.ID] = item
		}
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
