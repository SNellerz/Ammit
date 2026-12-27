// Package policy loads and applies repository-local Ammit security policy.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/scan"
)

const Version = 1

type Ignore struct {
	ID      string   `json:"id,omitempty"`
	Name    string   `json:"name,omitempty"`
	Reason  string   `json:"reason"`
	Expires string   `json:"expires,omitempty"`
	Targets []string `json:"targets,omitempty"`
}

type Policy struct {
	Version           int               `json:"version"`
	FailOn            string            `json:"fail_on,omitempty"`
	Ignore            []Ignore          `json:"ignore,omitempty"`
	SeverityOverrides map[string]string `json:"severity_overrides,omitempty"`
	Source            string            `json:"-"`
	expires           map[int]time.Time
}

// Discover loads an explicitly selected policy, or the first policy found in
// the standard search order. A missing implicitly discovered file is not an
// error.
func Discover(explicit, cwd string) (*Policy, error) {
	if explicit != "" {
		return Load(explicit)
	}
	local := filepath.Join(cwd, ".ammit.json")
	found, err := exists(local)
	if err != nil {
		return nil, fmt.Errorf("discover policy %q: %w", local, err)
	}
	if found {
		return Load(local)
	}
	configHome := os.Getenv("XDG_CONFIG_HOME")
	if configHome == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("discover policy: determine home directory: %w", err)
		}
		configHome = filepath.Join(home, ".config")
	}
	path := filepath.Join(configHome, "ammit", "policy.json")
	found, err = exists(path)
	if err != nil {
		return nil, fmt.Errorf("discover policy %q: %w", path, err)
	}
	if found {
		return Load(path)
	}
	return nil, nil
}

func Load(path string) (*Policy, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open policy %q: %w", path, err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	var p Policy
	if err := decoder.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse policy %q: %w", path, err)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("parse policy %q: multiple JSON values", path)
		}
		return nil, fmt.Errorf("parse policy %q: %w", path, err)
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		absolute = path
	}
	p.Source = absolute
	if err := p.Validate(); err != nil {
		return nil, fmt.Errorf("validate policy %q: %w", path, err)
	}
	return &p, nil
}

func (p *Policy) Validate() error {
	if p.Version != Version {
		return fmt.Errorf("version must be %d", Version)
	}
	if p.FailOn != "" && !validSeverity(p.FailOn) {
		return fmt.Errorf("fail_on must be CRITICAL, HIGH, MEDIUM, LOW, or INFO")
	}
	p.expires = make(map[int]time.Time)
	for i, ignore := range p.Ignore {
		if strings.TrimSpace(ignore.ID) == "" && strings.TrimSpace(ignore.Name) == "" {
			return fmt.Errorf("ignore[%d] must specify id or name", i)
		}
		if strings.TrimSpace(ignore.ID) != "" && !validRuleID(ignore.ID) {
			return fmt.Errorf("ignore[%d].id must look like AMMIT-AREA-001", i)
		}
		if strings.TrimSpace(ignore.Reason) == "" {
			return fmt.Errorf("ignore[%d].reason is required", i)
		}
		if ignore.Expires != "" {
			date, err := time.Parse("2006-01-02", ignore.Expires)
			if err != nil {
				return fmt.Errorf("ignore[%d].expires must be YYYY-MM-DD", i)
			}
			p.expires[i] = date.UTC()
		}
		for j, pattern := range ignore.Targets {
			if pattern == "" {
				return fmt.Errorf("ignore[%d].targets[%d] is empty", i, j)
			}
			if _, err := filepath.Match(pattern, "target"); err != nil {
				return fmt.Errorf("ignore[%d].targets[%d] is not a valid glob: %w", i, j, err)
			}
		}
	}
	for id, severity := range p.SeverityOverrides {
		if !validRuleID(id) {
			return fmt.Errorf("severity_overrides key %q must look like AMMIT-AREA-001", id)
		}
		if !validSeverity(severity) {
			return fmt.Errorf("severity_overrides[%q] must be CRITICAL, HIGH, MEDIUM, LOW, or INFO", id)
		}
	}
	return nil
}

// Apply returns findings with severity overrides and accepted suppressions
// applied. Expired, matching suppressions produce an informational policy
// finding so accepted risk cannot silently expire.
func (p *Policy) Apply(target string, findings []scan.Finding, now time.Time) []scan.Finding {
	out := make([]scan.Finding, 0, len(findings))
	seenExpired := make(map[string]bool)
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for _, finding := range findings {
		if severity, ok := p.SeverityOverrides[finding.ID]; ok {
			finding.Severity = scan.Severity(severity)
		}
		if finding.Status == scan.StatusPass {
			out = append(out, finding)
			continue
		}
		for i, ignore := range p.Ignore {
			if !ignore.matches(finding, target) {
				continue
			}
			expires, hasExpiry := p.expiration(i)
			if hasExpiry && !now.Before(expires) {
				key := finding.ID + "\x00" + ignore.Reason + "\x00" + ignore.Expires
				if !seenExpired[key] {
					out = append(out, expiredFinding(finding, ignore, p.Source))
					seenExpired[key] = true
				}
				continue
			}
			finding.Status = scan.StatusSuppressed
			finding.Suppression = &scan.Suppression{
				Reason: ignore.Reason, Expires: ignore.Expires, Source: p.Source,
			}
			break
		}
		out = append(out, finding)
	}
	return out
}

func expiredFinding(finding scan.Finding, ignore Ignore, source string) scan.Finding {
	return scan.Finding{
		ID:       "AMMIT-POLICY-001",
		Name:     "expired_suppression",
		Severity: scan.SeverityInfo,
		Status:   scan.StatusInfo,
		Title:    "Expired suppression",
		Detail:   fmt.Sprintf("suppression for %s expired on %s: %s", finding.ID, ignore.Expires, ignore.Reason),
		Evidence: map[string]any{"finding_id": finding.ID, "expires": ignore.Expires, "source": source},
	}
}

func (ignore Ignore) matches(finding scan.Finding, target string) bool {
	idMatches := ignore.ID == "" || ignore.ID == finding.ID
	nameMatches := ignore.Name == "" || ignore.Name == finding.Name
	if !idMatches || !nameMatches || len(ignore.Targets) == 0 {
		return idMatches && nameMatches
	}
	for _, pattern := range ignore.Targets {
		match, _ := filepath.Match(pattern, target)
		if match {
			return true
		}
	}
	return false
}

func (p *Policy) expiration(index int) (time.Time, bool) {
	if len(p.expires) == 0 && p.Ignore[index].Expires != "" {
		date, err := time.Parse("2006-01-02", p.Ignore[index].Expires)
		return date, err == nil
	}
	date, ok := p.expires[index]
	return date, ok
}

func validSeverity(value string) bool {
	switch value {
	case "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO":
		return true
	default:
		return false
	}
}

func validRuleID(value string) bool {
	parts := strings.Split(value, "-")
	if len(parts) != 3 || parts[0] != "AMMIT" || len(parts[1]) == 0 || len(parts[2]) == 0 {
		return false
	}
	for _, r := range parts[2] {
		if (r < '0' || r > '9') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	for _, r := range parts[1] {
		if r < 'A' || r > 'Z' {
			return false
		}
	}
	return true
}

func exists(path string) (bool, error) {
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.IsDir() {
		return false, fmt.Errorf("path is a directory")
	}
	return true, nil
}
