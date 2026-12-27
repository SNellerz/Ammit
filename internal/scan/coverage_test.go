package scan

import (
	"strings"
	"testing"

	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestUnknownFindingsDescribeMissingRuleInputs(t *testing.T) {
	snap := snapshot.Snapshot{
		Workload: &snapshot.Workload{Identity: "container"},
		Observations: []snapshot.Observation{
			{
				Field: "workload.privileged", State: snapshot.ObservationUnsupported,
				Confidence: snapshot.ConfidenceLow, Detail: "runtime does not expose privileged mode",
			},
		},
	}
	findings := UnknownFindings(snap)
	var privileged *Finding
	for i := range findings {
		if findings[i].ID == "AMMIT-PRIV-001" {
			privileged = &findings[i]
			break
		}
	}
	if privileged == nil {
		t.Fatal("missing privileged unknown finding")
	}
	if privileged.Status != StatusUnknown || privileged.Evidence["missing_fields"] == nil {
		t.Fatalf("unexpected privileged unknown: %+v", privileged)
	}
	if privileged.Detail == "" || privileged.Title == "" {
		t.Fatalf("unknown finding lacks explanation: %+v", privileged)
	}
	for _, finding := range findings {
		if strings.HasPrefix(finding.ID, "AMMIT-HOST") {
			t.Fatalf("workload audit produced host unknown %s", finding.ID)
		}
	}
}

func TestUnknownFindingsExcludeObservedEvidence(t *testing.T) {
	snap := snapshot.Snapshot{
		Workload: &snapshot.Workload{Identity: "container"},
		Observations: []snapshot.Observation{
			{
				Field: "workload.privileged", State: snapshot.ObservationObserved,
				Value: false, Confidence: snapshot.ConfidenceDefinitive,
			},
		},
	}
	for _, finding := range UnknownFindings(snap) {
		if finding.ID == "AMMIT-PRIV-001" {
			t.Fatalf("observed privileged field produced unknown: %+v", finding)
		}
	}
}
