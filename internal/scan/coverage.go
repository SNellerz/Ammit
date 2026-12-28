package scan

import (
	"fmt"
	"sort"
	"strings"

	"github.com/SNellerz/Ammit/internal/snapshot"
)

func UnknownFindings(snap snapshot.Snapshot) []Finding {
	observations := make(map[string]snapshot.Observation, len(snap.Observations))
	for _, observation := range snap.Observations {
		observations[observation.Field] = observation
	}
	out := make([]Finding, 0)
	for _, rule := range Rules() {
		if snap.Workload != nil && rule.Area == "HOST" {
			continue
		}
		if snap.Workload == nil && rule.Area != "HOST" {
			continue
		}
		if !rule.AppliesTo(snap.Target.Kind) {
			continue
		}
		missing := make([]string, 0, len(rule.Inputs))
		details := make([]string, 0, len(rule.Inputs))
		for _, requirement := range rule.Inputs {
			observation, ok := observations[requirement.Field]
			if ok && usableObservation(observation) && confidenceAtLeast(observation.Confidence, requirement.MinimumConfidence) {
				continue
			}
			missing = append(missing, requirement.Field)
			if ok {
				detail := string(observation.State)
				if observation.Detail != "" {
					detail += ": " + observation.Detail
				}
				details = append(details, requirement.Field+" ("+detail+")")
			} else {
				details = append(details, requirement.Field+" (not collected)")
			}
		}
		if len(missing) == 0 {
			continue
		}
		sort.Strings(missing)
		finding := findingBase(&rule)
		finding.Status = StatusUnknown
		finding.Title = "Unable to evaluate: " + rule.Title
		finding.Detail = fmt.Sprintf("Insufficient evidence for %s: %s.", rule.ID, strings.Join(details, ", "))
		finding.Evidence = map[string]any{"missing_fields": missing}
		out = append(out, finding)
	}
	return out
}

func usableObservation(observation snapshot.Observation) bool {
	switch observation.State {
	case snapshot.ObservationObserved, snapshot.ObservationInferred, snapshot.ObservationAbsent:
		return true
	default:
		return false
	}
}

func confidenceAtLeast(actual snapshot.Confidence, minimum Confidence) bool {
	rank := func(value snapshot.Confidence) int {
		switch value {
		case snapshot.ConfidenceDefinitive:
			return 4
		case snapshot.ConfidenceHigh:
			return 3
		case snapshot.ConfidenceMedium:
			return 2
		default:
			return 1
		}
	}
	return rank(actual) >= intRank(minimum)
}

func intRank(value Confidence) int {
	switch value {
	case ConfidenceDefinitive:
		return 4
	case ConfidenceHigh:
		return 3
	case ConfidenceMedium:
		return 2
	default:
		return 1
	}
}
