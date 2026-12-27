package output

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/SNellerz/Ammit/internal/scan"
)

var updateSARIFGolden = flag.Bool("update", false, "update SARIF golden files")

func TestWriteSARIFGolden(t *testing.T) {
	findings := []scan.Finding{{
		ID:       "AMMIT-PRIV-001",
		Name:     "privileged_mode",
		Severity: scan.SeverityCritical,
		Status:   scan.StatusFail,
		Title:    "Privileged mode",
		Detail:   "container runs in privileged mode",
		Evidence: map[string]any{"privileged": true},
	}}
	var out bytes.Buffer
	if err := WriteSARIF(&out, "1.2.3-test", "web", findings); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join("testdata", "report.golden.sarif")
	if *updateSARIFGolden {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("SARIF golden mismatch\n%s", out.Bytes())
	}

	var log map[string]any
	if err := json.Unmarshal(out.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	runs := log["runs"].([]any)
	run := runs[0].(map[string]any)
	result := run["results"].([]any)[0].(map[string]any)
	if result["ruleId"] != findings[0].ID || result["partialFingerprints"].(map[string]any)["ammit/v1"] == "" {
		t.Fatalf("missing rule or fingerprint: %v", result)
	}
}

func TestNormalizeTrivySeverity(t *testing.T) {
	for input, want := range map[string]scan.Severity{
		"high": scan.SeverityHigh, " medium ": scan.SeverityMedium,
		"UNKNOWN": scan.SeverityInfo, "": scan.SeverityInfo,
	} {
		if got := scan.NormalizeSeverity(input); got != want {
			t.Errorf("NormalizeSeverity(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestWriteSARIFUsesEmptyArrays(t *testing.T) {
	var out bytes.Buffer
	if err := WriteSARIFTargets(&out, "test", nil); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out.Bytes(), []byte(`"results":[]`)) {
		t.Fatalf("empty results must be an array: %s", out.Bytes())
	}
}

func TestWriteSARIFOmitsUnknownAndKeepsOneRun(t *testing.T) {
	var out bytes.Buffer
	finding := func(id string, status scan.Status) scan.Finding {
		return scan.Finding{ID: id, Severity: scan.SeverityHigh, Status: status}
	}
	err := WriteSARIFTargets(&out, "test", []SARIFTarget{
		{Name: "web", Findings: []scan.Finding{finding("AMMIT-PRIV-001", scan.StatusFail)}},
		{Name: "api", Findings: []scan.Finding{
			finding("AMMIT-USER-001", scan.StatusFail), finding("AMMIT-FS-001", scan.StatusUnknown),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(out.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 2 || log.Runs[0].Results[0].RuleID != "AMMIT-USER-001" {
		t.Fatalf("want one run with the two failures in target order: %+v", log.Runs)
	}
}

func TestWriteSARIFOmitPassingChecks(t *testing.T) {
	var out bytes.Buffer
	err := WriteSARIFTargets(&out, "test", []SARIFTarget{{
		Name: "web",
		Findings: []scan.Finding{{
			ID: "AMMIT-PRIV-001", Name: "privileged_mode",
			Severity: scan.SeverityCritical, Status: scan.StatusPass,
			Title: "Privileged mode", Detail: "not privileged",
		}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out.Bytes(), []byte(`"ruleId":"AMMIT-PRIV-001"`)) {
		t.Fatalf("passing checks must not become SARIF alerts: %s", out.Bytes())
	}
}
