package schema

import (
	"bytes"
	"testing"

	"github.com/SNellerz/Ammit/internal/report"
)

func TestGenerateDraft202012Deterministically(t *testing.T) {
	type sample struct {
		Name  string   `json:"name"`
		Notes string   `json:"notes,omitempty" jsonschema:"description=optional note"`
		Items []string `json:"items"`
	}
	first, err := Generate("sample", "https://example.test/sample.schema.json", sample{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := Generate("sample", "https://example.test/sample.schema.json", sample{})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := Bytes(first)
	b, _ := Bytes(second)
	if !bytes.Equal(a, b) {
		t.Fatalf("schema output changed:\n%s\n%s", a, b)
	}
	properties := first["properties"].(Document)
	notes := properties["notes"].(Document)
	if notes["description"] != "optional note" {
		t.Fatalf("jsonschema tag ignored: %#v", notes)
	}
}

func TestOptionalEmbeddedPointerFieldsAreNotRequired(t *testing.T) {
	doc, err := Generate("stats", "https://example.test/stats.schema.json", report.StatsReport{})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range doc["required"].([]string) {
		if value == "cpu_percent" || value == "online_cpus" {
			t.Fatalf("optional embedded metric %q is required", value)
		}
	}
}
