// Package conformance defines and validates the public synthetic corpus.
package conformance

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

const Version = 1

type Corpus struct {
	SchemaVersion int    `json:"schema_version"`
	Cases         []Case `json:"cases"`
}

type Case struct {
	ID                  string              `json:"id"`
	Description         string              `json:"description"`
	Source              snapshot.SourceKind `json:"source"`
	SecurityIntent      string              `json:"security_intent,omitempty"`
	SourceConfiguration SourceConfiguration `json:"source_configuration,omitempty"`
	Snapshot            *snapshot.Snapshot  `json:"snapshot,omitempty"`
	Expected            Expected            `json:"expected"`
	MustNotHappen       []string            `json:"must_not_happen,omitempty"`
	References          []string            `json:"references,omitempty"`
}

type SourceConfiguration struct {
	Fixtures      []string   `json:"fixtures,omitempty"`
	Target        string     `json:"target,omitempty"`
	TargetService string     `json:"target_service,omitempty"`
	CollectedAt   *time.Time `json:"collected_at,omitempty"`
}

type Expected struct {
	Findings       []ExpectedFinding      `json:"findings"`
	Coverage       snapshot.CoverageState `json:"coverage"`
	AttackPaths    int                    `json:"attack_paths,omitempty"`
	Confidence     snapshot.Confidence    `json:"confidence,omitempty"`
	Absent         []string               `json:"absent,omitempty"`
	OutputExcludes []string               `json:"output_excludes,omitempty"`
}

type ExpectedFinding struct {
	ID     string      `json:"id"`
	Status scan.Status `json:"status" jsonschema:"enum=fail|pass|unknown|info|error|suppressed"`
	Reason string      `json:"reason,omitempty"`
}

type Result struct {
	CaseID string   `json:"case_id"`
	Passed bool     `json:"passed"`
	Errors []string `json:"errors,omitempty"`
}

type Report struct {
	Passed  int      `json:"passed"`
	Failed  int      `json:"failed"`
	Results []Result `json:"results"`
}

func Load(path string) (Corpus, error) {
	file, err := os.Open(path)
	if err != nil {
		return Corpus{}, err
	}
	defer file.Close()
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	var corpus Corpus
	if err := decoder.Decode(&corpus); err != nil {
		return Corpus{}, err
	}
	if corpus.SchemaVersion != Version {
		return Corpus{}, fmt.Errorf("conformance schema_version must be %d", Version)
	}
	ids := map[string]bool{}
	for _, item := range corpus.Cases {
		if item.ID == "" || ids[item.ID] {
			return Corpus{}, fmt.Errorf("duplicate or empty conformance case ID %q", item.ID)
		}
		ids[item.ID] = true
	}
	return corpus, nil
}

func ValidateAudit(test Case, audit report.AuditReport) Result {
	result := Result{CaseID: test.ID, Passed: true}
	actual := make(map[string][]scan.Status)
	for _, finding := range audit.Findings {
		actual[finding.ID] = append(actual[finding.ID], finding.Status)
	}
	for _, expected := range test.Expected.Findings {
		statuses := actual[expected.ID]
		found := false
		for _, status := range statuses {
			if status == expected.Status {
				found = true
				break
			}
		}
		if !found {
			result.Errors = append(result.Errors, fmt.Sprintf(
				"%s statuses = %q, missing %q", expected.ID, statuses, expected.Status))
		}
	}
	for _, absent := range test.Expected.Absent {
		if len(actual[absent]) > 0 {
			result.Errors = append(result.Errors, fmt.Sprintf(
				"%s is present with statuses %q, want absent", absent, actual[absent]))
		}
	}
	if audit.Coverage.Overall != test.Expected.Coverage {
		result.Errors = append(result.Errors, fmt.Sprintf(
			"coverage = %q, want %q", audit.Coverage.Overall, test.Expected.Coverage))
	}
	if len(audit.AttackPaths) != test.Expected.AttackPaths {
		result.Errors = append(result.Errors, fmt.Sprintf(
			"attack paths = %d, want %d", len(audit.AttackPaths), test.Expected.AttackPaths))
	}
	if test.Expected.Confidence != "" && audit.Coverage.Confidence != test.Expected.Confidence {
		result.Errors = append(result.Errors, fmt.Sprintf(
			"confidence = %q, want %q", audit.Coverage.Confidence, test.Expected.Confidence))
	}
	encoded, err := json.Marshal(audit)
	if err != nil {
		result.Errors = append(result.Errors, "encode audit for output assertions: "+err.Error())
	} else {
		for _, forbidden := range test.Expected.OutputExcludes {
			if strings.Contains(string(encoded), forbidden) {
				result.Errors = append(result.Errors, fmt.Sprintf(
					"audit output contains %q", forbidden))
			}
		}
	}
	result.Passed = len(result.Errors) == 0
	return result
}

func Run(corpus Corpus, audits map[string]report.AuditReport) (Report, error) {
	out := Report{Results: make([]Result, 0, len(corpus.Cases))}
	for _, item := range corpus.Cases {
		audit, ok := audits[item.ID]
		if !ok {
			return Report{}, fmt.Errorf("missing audit result for conformance case %q", item.ID)
		}
		result := ValidateAudit(item, audit)
		out.Results = append(out.Results, result)
		if result.Passed {
			out.Passed++
		} else {
			out.Failed++
		}
	}
	sort.SliceStable(out.Results, func(i, j int) bool { return out.Results[i].CaseID < out.Results[j].CaseID })
	return out, nil
}

func DefaultCorpusPath(root string) (string, error) {
	path := filepath.Join(root, "test", "conformance", "corpus.json")
	if _, err := os.Stat(path); err != nil {
		return "", errors.New("public conformance corpus is missing: " + path)
	}
	return path, nil
}

func SnapshotFiles(root string, corpus Corpus) ([]string, error) {
	files := make([]string, 0, len(corpus.Cases))
	for _, item := range corpus.Cases {
		if strings.TrimSpace(item.ID) == "" {
			return nil, errors.New("conformance case ID is empty")
		}
		if item.Snapshot != nil {
			files = append(files, filepath.Join(root, "test", "conformance", string(item.Source), item.ID+".json"))
		}
		for _, fixture := range item.SourceConfiguration.Fixtures {
			files = append(files, filepath.Join(root, "test", "conformance", fixture))
		}
	}
	return files, nil
}
