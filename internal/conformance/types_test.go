package conformance

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/SNellerz/Ammit/internal/scan"
)

func TestPublicCorpusLoads(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	corpus, err := Load(filepath.Join(root, "test", "conformance", "corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	if corpus.SchemaVersion != Version || len(corpus.Cases) == 0 {
		t.Fatalf("invalid corpus: %+v", corpus)
	}
}

// A rule without a positive case could stop working without any test noticing.
func TestEveryRuleHasPositiveCase(t *testing.T) {
	corpus, err := Load(filepath.Join("..", "..", "test", "conformance", "corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	covered := map[string]bool{}
	for _, item := range corpus.Cases {
		for _, finding := range item.Expected.Findings {
			if finding.Status == scan.StatusFail || finding.Status == scan.StatusInfo {
				covered[finding.ID] = true
			}
		}
	}
	for _, rule := range scan.Rules() {
		if !covered[rule.ID] {
			t.Errorf("%s has no conformance case that expects a finding", rule.ID)
		}
	}
}

func TestCorpusRejectsDuplicateIDs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "corpus.json")
	data := []byte(`{"schema_version":1,"cases":[{"id":"same"},{"id":"same"}]}`)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("duplicate case IDs accepted")
	}
}
