package conformance

import (
	"os"
	"path/filepath"
	"testing"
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
