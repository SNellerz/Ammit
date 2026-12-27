// Package output contains machine-oriented report encoders.
package output

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"

	"github.com/SNellerz/Ammit/internal/scan"
)

const sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
	SemanticVersion string      `json:"semanticVersion"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription,omitempty"`
	Help             sarifText      `json:"help,omitempty"`
	Properties       ruleProperties `json:"properties"`
}

type ruleProperties struct {
	SecuritySeverity string   `json:"security-severity"`
	Tags             []string `json:"tags,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations,omitempty"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type sarifLocation struct {
	LogicalLocations []logicalLocation `json:"logicalLocations,omitempty"`
}

type logicalLocation struct {
	Name               string `json:"name"`
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

type sarifText struct {
	Text string `json:"text"`
}

// SARIFTarget groups findings that belong to one logical scan location.
type SARIFTarget struct {
	Name     string
	Findings []scan.Finding
}

// WriteSARIF writes a deterministic SARIF 2.1.0 log for the supplied findings.
// target identifies the logical container, host, or aggregate being scanned.
func WriteSARIF(w io.Writer, version, target string, findings []scan.Finding) error {
	return WriteSARIFTargets(w, version, []SARIFTarget{{Name: target, Findings: findings}})
}

// WriteSARIFTargets writes one SARIF run per logical container. This keeps
// host-wide scan locations and fingerprints attributable to the right target.
func WriteSARIFTargets(w io.Writer, version string, targets []SARIFTarget) error {
	if len(targets) == 0 {
		targets = []SARIFTarget{{}}
	}
	rulesByID := make(map[string]sarifRule)
	for _, rule := range scan.Rules() {
		rulesByID[rule.ID] = sarifRule{
			ID:               rule.ID,
			Name:             rule.Name,
			ShortDescription: sarifText{Text: rule.Title},
			FullDescription:  sarifText{Text: rule.Rationale},
			Help:             sarifText{Text: rule.Remediation.Text},
			Properties: ruleProperties{
				SecuritySeverity: securitySeverity(rule.Severity),
				Tags:             []string{"security", rule.Area},
			},
		}
	}

	resultsByTarget := make(map[string][]sarifResult)
	targetNames := make([]string, 0, len(targets))
	for _, target := range targets {
		targetNames = append(targetNames, target.Name)
		results := make([]sarifResult, 0, len(target.Findings))
		for _, finding := range target.Findings {
			if finding.Status == scan.StatusSuppressed || finding.Status == scan.StatusPass {
				continue
			}
			if _, ok := rulesByID[finding.ID]; !ok {
				help := ""
				if finding.Remediation != nil {
					help = finding.Remediation.Text
				}
				rulesByID[finding.ID] = sarifRule{
					ID:               finding.ID,
					Name:             finding.Name,
					ShortDescription: sarifText{Text: finding.Title},
					Help:             sarifText{Text: help},
					Properties: ruleProperties{
						SecuritySeverity: securitySeverity(finding.Severity),
						Tags:             []string{"security"},
					},
				}
			}
			result := sarifResult{
				RuleID:  finding.ID,
				Level:   sarifLevel(finding.Severity),
				Message: sarifText{Text: finding.Detail},
			}
			if target.Name != "" {
				result.Locations = []sarifLocation{{LogicalLocations: []logicalLocation{{
					Name: target.Name, FullyQualifiedName: target.Name, Kind: "container",
				}}}}
			}
			payload := struct {
				ID       string         `json:"id"`
				Evidence map[string]any `json:"evidence,omitempty"`
			}{ID: finding.ID, Evidence: finding.Evidence}
			encoded, _ := json.Marshal(payload)
			sum := sha256.Sum256(encoded)
			result.PartialFingerprints = map[string]string{"ammit/v1": hex.EncodeToString(sum[:])}
			results = append(results, result)
		}
		combined := resultsByTarget[target.Name]
		if combined == nil {
			combined = []sarifResult{}
		}
		resultsByTarget[target.Name] = append(combined, results...)
	}
	sort.Strings(targetNames)

	ruleIDs := make([]string, 0, len(rulesByID))
	for id := range rulesByID {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, rulesByID[id])
	}

	runs := make([]sarifRun, 0, len(targetNames))
	seenTargets := map[string]bool{}
	for _, name := range targetNames {
		if seenTargets[name] {
			continue
		}
		seenTargets[name] = true
		runs = append(runs, sarifRun{
			Tool: sarifTool{Driver: sarifDriver{
				Name: "ammit", InformationURI: "https://github.com/SNellerz/Ammit",
				Rules: rules, SemanticVersion: version,
			}},
			Results: resultsByTarget[name],
		})
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(sarifLog{
		Version: "2.1.0",
		Schema:  sarifSchema,
		Runs:    runs,
	})
}

func sarifLevel(severity scan.Severity) string {
	switch severity {
	case scan.SeverityCritical, scan.SeverityHigh:
		return "error"
	case scan.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func securitySeverity(severity scan.Severity) string {
	switch severity {
	case scan.SeverityCritical:
		return "9.0"
	case scan.SeverityHigh:
		return "7.0"
	case scan.SeverityMedium:
		return "5.0"
	case scan.SeverityLow:
		return "3.0"
	default:
		return "1.0"
	}
}
