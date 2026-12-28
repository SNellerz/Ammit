package standards

import "testing"

func TestNISTMappingsAreConsistent(t *testing.T) {
	usedOutcomes, usedControls := map[string]bool{}, map[string]bool{}
	seen := map[string]bool{}
	for _, group := range nistMappings {
		for _, rule := range group.rules {
			if seen[rule] {
				t.Errorf("%s is mapped twice", rule)
			}
			seen[rule] = true
		}
		linked := map[string]bool{}
		for _, outcome := range group.outcomes {
			usedOutcomes[outcome] = true
			if csfOutcomes[outcome] == "" {
				t.Errorf("%s has no outcome text", outcome)
			}
			supported := false
			for _, control := range csfControls[outcome] {
				linked[control] = true
				for _, mapped := range group.controls {
					supported = supported || control == mapped
				}
			}
			if !supported {
				t.Errorf("%v: no mapped control supports %s", group.rules, outcome)
			}
		}
		for _, control := range group.controls {
			usedControls[control] = true
			if sp80053Controls[control] == "" {
				t.Errorf("%s has no control name", control)
			}
			if !linked[control] {
				t.Errorf("%v: %s does not support a mapped outcome", group.rules, control)
			}
		}
	}
	if len(usedOutcomes) != len(csfOutcomes) || len(usedControls) != len(sp80053Controls) {
		t.Errorf("unused entries: %d of %d outcomes and %d of %d controls are used",
			len(usedOutcomes), len(csfOutcomes), len(usedControls), len(sp80053Controls))
	}
}
