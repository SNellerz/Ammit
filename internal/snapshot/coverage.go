package snapshot

import "sort"

type CoverageState string

const (
	CoverageComplete     CoverageState = "complete"
	CoveragePartial      CoverageState = "partial"
	CoverageUnsupported  CoverageState = "unsupported"
	CoverageError        CoverageState = "error"
	CoverageNotRequested CoverageState = "not_requested"
)

type DomainCoverage struct {
	Domain        string        `json:"domain"`
	State         CoverageState `json:"state" jsonschema:"enum=complete|partial|unsupported|error|not_requested"`
	Fields        int           `json:"fields"`
	Observed      int           `json:"observed"`
	Confidence    Confidence    `json:"confidence"`
	MissingFields []string      `json:"missing_fields,omitempty"`
}

type Coverage struct {
	Overall    CoverageState    `json:"overall"`
	Confidence Confidence       `json:"confidence"`
	Domains    []DomainCoverage `json:"domains"`
	Unknowns   []Observation    `json:"unknowns,omitempty"`
}

type fieldDomain struct {
	name   string
	fields []string
}

var coverageDomains = []fieldDomain{
	{"identity", []string{"workload.identity", "workload.image_ref", "workload.runtime", "workload.state"}},
	{"privilege", []string{"workload.user", "workload.privileged", "workload.capabilities", "workload.security_options", "workload.apparmor_profile"}},
	{"filesystem", []string{"workload.readonly_rootfs", "workload.mounts", "workload.devices", "workload.masked_paths", "workload.readonly_paths"}},
	{"namespaces", []string{"workload.namespaces"}},
	{"network", []string{"workload.ports", "workload.publish_all_ports", "workload.extra_hosts"}},
	{"resources", []string{"workload.resources"}},
	{"environment", []string{"workload.environment", "workload.command"}},
	{"image", []string{"image.id", "image.reference", "image.created", "image.user"}},
	{"host", []string{"host.runtime", "host.security_options", "host.cgroup", "host.userns_remap", "host.live_restore", "host.experimental", "host.insecure_registries", "host.swarm_state", "host.api_exposure"}},
}

func BuildCoverage(observations []Observation) Coverage {
	byField := make(map[string]Observation, len(observations))
	unknowns := make([]Observation, 0)
	for _, observation := range observations {
		byField[observation.Field] = observation
		switch observation.State {
		case ObservationUnsupported, ObservationError, ObservationNotRequested:
			unknowns = append(unknowns, observation)
		}
	}

	domains := make([]DomainCoverage, 0, len(coverageDomains))
	overall := CoverageNotRequested
	overallConfidence := ConfidenceDefinitive
	totalObserved := 0
	totalFields := 0
	hasError := false
	for _, domain := range coverageDomains {
		coverage := DomainCoverage{
			Domain: domain.name, State: CoverageComplete,
			Fields: len(domain.fields), Confidence: ConfidenceDefinitive,
		}
		for _, field := range domain.fields {
			observation, ok := byField[field]
			if ok && (observation.State == ObservationObserved || observation.State == ObservationInferred || observation.State == ObservationAbsent) {
				coverage.Observed++
				coverage.Confidence = lowerConfidence(coverage.Confidence, observation.Confidence)
				continue
			}
			coverage.MissingFields = append(coverage.MissingFields, field)
		}
		coverage.State = coverageState(coverage.Observed, coverage.Fields)
		totalObserved += coverage.Observed
		totalFields += coverage.Fields
		for _, field := range coverage.MissingFields {
			observation, ok := byField[field]
			if !ok {
				coverage.Confidence = lowerConfidence(coverage.Confidence, ConfidenceLow)
				continue
			}
			if observation.State == ObservationError {
				hasError = true
			}
			coverage.Confidence = lowerConfidence(coverage.Confidence, observation.Confidence)
		}
		overallConfidence = lowerConfidence(overallConfidence, coverage.Confidence)
		domains = append(domains, coverage)
	}
	switch {
	case hasError:
		overall = CoverageError
	case totalFields == 0 || totalObserved == totalFields:
		overall = CoverageComplete
	case totalObserved > 0:
		overall = CoveragePartial
	default:
		overall = CoverageUnsupported
	}
	if overall != CoverageComplete && overallConfidence == ConfidenceDefinitive {
		overallConfidence = ConfidenceHigh
	}

	sort.SliceStable(unknowns, func(i, j int) bool {
		return unknowns[i].Field < unknowns[j].Field
	})
	return Coverage{
		Overall: overall, Confidence: overallConfidence,
		Domains: domains, Unknowns: unknowns,
	}
}

func coverageState(observed, fields int) CoverageState {
	switch {
	case fields == 0 || observed == fields:
		return CoverageComplete
	case observed == 0:
		return CoverageUnsupported
	default:
		return CoveragePartial
	}
}

func lowerConfidence(current, candidate Confidence) Confidence {
	rank := func(value Confidence) int {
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
	if candidate == "" {
		return ConfidenceLow
	}
	if rank(candidate) < rank(current) {
		return candidate
	}
	return current
}
