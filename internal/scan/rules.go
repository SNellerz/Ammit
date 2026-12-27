package scan

import (
	"sort"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/docker"
)

// RULESET_VERSION changes when rule semantics or severities change.
const RULESET_VERSION = "2026.12"

// Target contains all inputs available to registered rules.
type Target struct {
	Inspection  *docker.Inspection
	Info        *docker.Info
	Image       *docker.ImageInspection
	ImageMaxAge time.Duration
	Now         time.Time
}

// Rule describes and evaluates one stable security check.
type Rule struct {
	ID          string
	Name        string
	Title       string
	Area        string
	Severity    Severity
	Description string
	Rationale   string
	References  []string
	Remediation Remediation
	Evaluate    func(t *Target, r *Rule) []Finding
}

// RunOptions controls which findings a report includes.
type RunOptions struct {
	Ignore      []string
	MinSeverity Severity
	IncludePass bool
	ImageMaxAge time.Duration
	Now         time.Time
}

// Report is the aggregate, machine-readable result of a ruleset run.
type Report struct {
	Findings []Finding        `json:"findings"`
	Summary  map[Severity]int `json:"summary"`
	Verdict  Verdict          `json:"verdict"`
	Ruleset  string           `json:"ruleset"`
}

var registry []Rule

func registerRule(rule Rule) {
	registry = append(registry, rule)
}

// Rules returns a copy of the registry sorted by stable ID.
func Rules() []Rule {
	rules := append([]Rule(nil), registry...)
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	return rules
}

// Lookup finds a rule by ID or stable name.
func Lookup(value string) (Rule, bool) {
	value = strings.TrimSpace(value)
	for _, rule := range registry {
		if strings.EqualFold(rule.ID, value) || strings.EqualFold(rule.Name, value) {
			return rule, true
		}
	}
	return Rule{}, false
}

// Run evaluates every enabled registry rule in deterministic order.
func Run(target *Target, opts RunOptions) Report {
	if target == nil {
		target = &Target{}
	}
	effective := *target
	if effective.ImageMaxAge == 0 {
		effective.ImageMaxAge = opts.ImageMaxAge
	}
	if effective.ImageMaxAge == 0 {
		effective.ImageMaxAge = 180 * 24 * time.Hour
	}
	if effective.Now.IsZero() {
		effective.Now = opts.Now
	}
	if effective.Now.IsZero() {
		effective.Now = time.Now().UTC()
	}
	target = &effective

	ignored := make(map[string]bool, len(opts.Ignore))
	for _, value := range opts.Ignore {
		ignored[value] = true
	}

	rep := Report{
		Findings: []Finding{},
		Summary:  map[Severity]int{},
		Verdict:  VerdictWorthy,
		Ruleset:  RULESET_VERSION,
	}
	for _, rule := range Rules() {
		if ignored[rule.ID] || ignored[rule.Name] || rule.Evaluate == nil {
			continue
		}
		for _, finding := range rule.Evaluate(target, &rule) {
			if finding.Status == StatusPass && !opts.IncludePass {
				continue
			}
			if finding.Status != StatusPass && opts.MinSeverity != "" &&
				finding.Severity.Rank() < opts.MinSeverity.Rank() {
				continue
			}
			rep.Findings = append(rep.Findings, finding)
			rep.Summary[finding.Severity]++
		}
	}
	for _, finding := range rep.Findings {
		switch finding.Status {
		case StatusFail, StatusError:
			if finding.Severity == SeverityCritical {
				rep.Verdict = VerdictDevoured
				return rep
			}
			rep.Verdict = VerdictWeighed
		}
	}
	return rep
}

// Config preserves the original entry point while returning structured findings.
func Config(ins *docker.Inspection) []Finding {
	return Run(&Target{Inspection: ins}, RunOptions{IncludePass: true}).Findings
}

func findingBase(rule *Rule) Finding {
	remediation := rule.Remediation
	return Finding{
		ID:          rule.ID,
		Name:        rule.Name,
		Severity:    rule.Severity,
		Title:       rule.Title,
		Remediation: &remediation,
		References:  append([]string(nil), rule.References...),
	}
}

func pass(rule *Rule, detail string) Finding {
	f := findingBase(rule)
	f.Status = StatusPass
	f.Detail = detail
	return f
}

func fail(rule *Rule, detail string, evidence map[string]any) Finding {
	f := findingBase(rule)
	f.Status = StatusFail
	f.Detail = detail
	f.Evidence = evidence
	return f
}

func info(rule *Rule, detail string, evidence map[string]any) Finding {
	f := findingBase(rule)
	f.Status = StatusInfo
	f.Detail = detail
	f.Evidence = evidence
	return f
}
