package scan

import "strings"

// Severity describes the potential impact of a finding.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// Rank returns a comparable severity rank. Unknown severities rank below INFO.
func (s Severity) Rank() int {
	switch Severity(strings.ToUpper(string(s))) {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// NormalizeSeverity converts external severity labels to Ammit's stable scale.
// Values that cannot be classified are deliberately mapped to INFO.
func NormalizeSeverity(value string) Severity {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case string(SeverityCritical):
		return SeverityCritical
	case string(SeverityHigh):
		return SeverityHigh
	case string(SeverityMedium):
		return SeverityMedium
	case string(SeverityLow):
		return SeverityLow
	case string(SeverityInfo):
		return SeverityInfo
	default:
		return SeverityInfo
	}
}

// Status describes whether a rule failed, passed, or could not complete.
type Status string

const (
	StatusFail       Status = "fail"
	StatusPass       Status = "pass"
	StatusInfo       Status = "info"
	StatusSuppressed Status = "suppressed"
	StatusError      Status = "error"
	StatusUnknown    Status = "unknown"
)

// Verdict is the aggregate outcome of a scan.
type Verdict string

const (
	VerdictWorthy   Verdict = "WORTHY"
	VerdictDevoured Verdict = "DEVOURED"
	VerdictWeighed  Verdict = "WEIGHED"
)

// Remediation gives a human fix and optional command/configuration examples.
type Remediation struct {
	Text      string `json:"text"`
	DockerRun string `json:"docker_run,omitempty"`
	Compose   string `json:"compose,omitempty"`
}

// Suppression records why a finding is no longer active.
type Suppression struct {
	Reason  string `json:"reason"`
	Expires string `json:"expires,omitempty"`
	Source  string `json:"source,omitempty"`
}

// Finding is a stable, machine-consumable security result.
type Finding struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Severity    Severity       `json:"severity"`
	Status      Status         `json:"status"`
	Title       string         `json:"title"`
	Detail      string         `json:"detail"`
	Evidence    map[string]any `json:"evidence,omitempty"`
	Remediation *Remediation   `json:"remediation,omitempty"`
	References  []string       `json:"references,omitempty"`
	Suppression *Suppression   `json:"suppression,omitempty"`
}
