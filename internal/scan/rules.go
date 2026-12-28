package scan

import (
	"sort"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/snapshot"
	"github.com/SNellerz/Ammit/internal/standards"
)

// RULESET_VERSION changes when rule semantics or severities change.
const RULESET_VERSION = "2026.12.2"

// Target contains all inputs available to registered rules.
type Target struct {
	Inspection  *docker.Inspection
	Info        *docker.Info
	Image       *docker.ImageInspection
	ImageMaxAge time.Duration
	Now         time.Time
	Source      snapshot.SourceKind
	// Workload is the normalized view of Inspection used by source-neutral rules.
	Workload *snapshot.Workload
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
	Inputs      []InputRequirement
	Standards   []standards.Mapping
	// Sources limits the rule to these sources; empty means all.
	Sources  []snapshot.SourceKind
	Evaluate func(t *Target, r *Rule) []Finding
}

type InputRequirement struct {
	Field             string     `json:"field"`
	MinimumConfidence Confidence `json:"minimum_confidence" jsonschema:"enum=definitive|high|medium|low"`
}

type Confidence string

const (
	ConfidenceDefinitive Confidence = "definitive"
	ConfidenceHigh       Confidence = "high"
	ConfidenceMedium     Confidence = "medium"
	ConfidenceLow        Confidence = "low"
)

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
	if len(rule.Inputs) == 0 {
		rule.Inputs = defaultInputs(rule.ID)
	}
	rule.Standards = standards.Sorted(standards.ForRule(rule.ID))
	registry = append(registry, rule)
}

func defaultInputs(id string) []InputRequirement {
	require := func(fields ...string) []InputRequirement {
		inputs := make([]InputRequirement, 0, len(fields))
		for _, field := range fields {
			inputs = append(inputs, InputRequirement{
				Field: field, MinimumConfidence: ConfidenceMedium,
			})
		}
		return inputs
	}
	switch {
	case id == "AMMIT-PRIV-001":
		return require("workload.privileged")
	case id == "AMMIT-USER-001":
		return require("workload.user")
	case id == "AMMIT-USER-002":
		return require("workload.group")
	case id == "AMMIT-CMD-001":
		return require("workload.command")
	case id == "AMMIT-ENV-002":
		return require("workload.environment")
	case id == "AMMIT-ENV-003":
		return require("workload.secret_environment")
	case id == "AMMIT-DEV-005":
		return require("workload.device_cgroup_rules")
	case id == "AMMIT-NET-005":
		return require("workload.namespaces")
	case id == "AMMIT-NET-006":
		return require("workload.ports")
	case id == "AMMIT-RES-004":
		return require("workload.resources.cpu")
	case id == "AMMIT-K8S-001":
		return require("workload.service_account_token")
	case id == "AMMIT-K8S-002":
		return require("workload.host_users")
	case id == "AMMIT-K8S-003":
		return require("workload.seccomp_profile")
	case id == "AMMIT-K8S-004":
		return require("workload.share_process_namespace")
	case id == "AMMIT-K8S-005":
		return require("workload.mounts")
	case id == "AMMIT-K8S-006":
		return require("workload.host_process")
	case id == "AMMIT-HOST-009":
		return require("host.api_exposure")
	case id == "AMMIT-PRIV-002":
		return require("workload.lifecycle_hooks")
	case id == "AMMIT-CMD-002", id == "AMMIT-CMD-003":
		return require("workload.command")
	case id == "AMMIT-ENV-004", id == "AMMIT-ENV-005", id == "AMMIT-ENV-006":
		return require("workload.environment")
	case id == "AMMIT-RES-005":
		return require("workload.resources.oom_score")
	case id == "AMMIT-K8S-007":
		return require("workload.privileged_siblings")
	case id == "AMMIT-K8S-008":
		return require("workload.kubernetes_namespace")
	case id == "AMMIT-K8S-009":
		return require("workload.tolerations")
	case id == "AMMIT-HOST-010":
		return require("host.resource_controls")
	case strings.HasPrefix(id, "AMMIT-CAP-"):
		return require("workload.capabilities")
	case strings.HasPrefix(id, "AMMIT-MOUNT-"):
		return require("workload.mounts")
	case strings.HasPrefix(id, "AMMIT-DEV-"):
		return require("workload.devices")
	case id == "AMMIT-FS-001":
		return require("workload.readonly_rootfs")
	case id == "AMMIT-FS-002":
		return require("workload.privileged", "workload.masked_paths", "workload.readonly_paths")
	case id == "AMMIT-SECOPT-006":
		return require("workload.sysctls")
	case id == "AMMIT-SECOPT-007":
		return require("workload.apparmor_profile", "host.security_options")
	case strings.HasPrefix(id, "AMMIT-SECOPT-"):
		return require("workload.security_options")
	case strings.HasPrefix(id, "AMMIT-NS-"):
		return require("workload.namespaces")
	case id == "AMMIT-RES-001":
		return require("workload.resources.pids")
	case id == "AMMIT-RES-002":
		return require("workload.resources.oom_kill")
	case id == "AMMIT-RES-003":
		return require("workload.resources.memory")
	case id == "AMMIT-NET-001":
		return require("workload.namespaces")
	case id == "AMMIT-NET-002":
		return require("workload.ports")
	case id == "AMMIT-NET-003":
		return require("workload.publish_all_ports")
	case id == "AMMIT-NET-004":
		return require("workload.extra_hosts")
	case id == "AMMIT-LOG-001":
		return require("workload.log_driver")
	case id == "AMMIT-RT-001":
		return require("workload.runtime", "host.runtime")
	case id == "AMMIT-ENV-001":
		return require("workload.environment")
	case id == "AMMIT-IMG-001":
		return require("workload.image_ref")
	case id == "AMMIT-IMG-002":
		return require("workload.image_ref", "image.id")
	case id == "AMMIT-IMG-003":
		return require("image.created")
	case id == "AMMIT-HOST-001", id == "AMMIT-HOST-004":
		return require("host.security_options")
	case id == "AMMIT-HOST-002":
		return require("host.userns_remap")
	case id == "AMMIT-HOST-003":
		return require("host.live_restore")
	case id == "AMMIT-HOST-005":
		return require("host.cgroup")
	case id == "AMMIT-HOST-006":
		return require("host.experimental")
	case id == "AMMIT-HOST-007":
		return require("host.insecure_registries")
	case id == "AMMIT-HOST-008":
		return require("host.swarm_state")
	default:
		return nil
	}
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
		if ignored[rule.ID] || ignored[rule.Name] || rule.Evaluate == nil || !rule.AppliesTo(target.Source) {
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
