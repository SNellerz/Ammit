// Package output contains machine-oriented report encoders.
package output

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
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
	PhysicalLocation physicalLocation  `json:"physicalLocation"`
	LogicalLocations []logicalLocation `json:"logicalLocations,omitempty"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           region           `json:"region"`
}

type artifactLocation struct {
	URI string `json:"uri"`
}

type region struct {
	StartLine int `json:"startLine"`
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
	Name string
	// URI is the repository-relative file the target was read from. It is left
	// empty for runtime targets, which get a placeholder path.
	URI      string
	Findings []scan.Finding
}

// WriteSARIF writes a deterministic SARIF 2.1.0 log for the supplied findings.
// target identifies the logical container, host, or aggregate being scanned.
func WriteSARIF(w io.Writer, version, target string, findings []scan.Finding) error {
	return WriteSARIFTargets(w, version, []SARIFTarget{{Name: target, Findings: findings}})
}

// WriteSARIFTargets writes a single SARIF run covering every target, ordered by
// name. GitHub code scanning rejects several runs of one tool in a file.
func WriteSARIFTargets(w io.Writer, version string, targets []SARIFTarget) error {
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

	ordered := append([]SARIFTarget(nil), targets...)
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Name < ordered[j].Name })
	results := []sarifResult{}
	for _, target := range ordered {
		for _, finding := range target.Findings {
			// An unknown is missing evidence, not a detected problem.
			switch finding.Status {
			case scan.StatusSuppressed, scan.StatusPass, scan.StatusUnknown:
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
			location := sarifLocation{PhysicalLocation: physicalLocation{
				ArtifactLocation: artifactLocation{URI: targetURI(target)},
				Region:           region{StartLine: 1},
			}}
			if target.Name != "" {
				location.LogicalLocations = []logicalLocation{{
					Name: target.Name, FullyQualifiedName: target.Name, Kind: "container",
				}}
			}
			result.Locations = []sarifLocation{location}
			payload := struct {
				ID       string         `json:"id"`
				Evidence map[string]any `json:"evidence,omitempty"`
			}{ID: finding.ID, Evidence: finding.Evidence}
			encoded, _ := json.Marshal(payload)
			sum := sha256.Sum256(encoded)
			fingerprint := hex.EncodeToString(sum[:])
			// GitHub tracks alerts by primaryLocationLineHash, and every result
			// for a target shares line 1.
			result.PartialFingerprints = map[string]string{
				"ammit/v1": fingerprint, "primaryLocationLineHash": fingerprint,
			}
			results = append(results, result)
		}
	}

	ruleIDs := make([]string, 0, len(rulesByID))
	for id := range rulesByID {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Strings(ruleIDs)
	rules := make([]sarifRule, 0, len(ruleIDs))
	for _, id := range ruleIDs {
		rules = append(rules, rulesByID[id])
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(sarifLog{
		Version: "2.1.0",
		Schema:  sarifSchema,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name: "ammit", InformationURI: "https://github.com/SNellerz/Ammit",
				Rules: rules, SemanticVersion: version,
			}},
			Results: results,
		}},
	})
}

func targetURI(target SARIFTarget) string {
	if target.URI != "" {
		return target.URI
	}
	name := target.Name
	if name == "" {
		name = "target"
	}
	return (&url.URL{Path: "ammit/" + name}).EscapedPath()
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
