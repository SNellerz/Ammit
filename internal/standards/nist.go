package standards

import (
	"slices"
	"strings"
)

const (
	csfStandard    = "NIST CSF"
	csfVersion     = "2.0"
	sp80053        = "NIST SP 800-53"
	sp80053Release = "Rev. 5, Release 5.2.0"
)

// csfOutcomes holds the CSF 2.0 subcategories that rules relate to, with the
// outcome text from NIST CSWP 29.
var csfOutcomes = map[string]string{
	"ID.RA-09": "The authenticity and integrity of hardware and software are assessed prior to acquisition and use",
	"PR.AA-01": "Identities and credentials for authorized users, services, and hardware are managed by the organization",
	"PR.AA-03": "Users, services, and hardware are authenticated",
	"PR.AA-05": "Access permissions, entitlements, and authorizations are defined in a policy, managed, enforced, and reviewed, and incorporate the principles of least privilege and separation of duties",
	"PR.DS-02": "The confidentiality, integrity, and availability of data-in-transit are protected",
	"PR.DS-10": "The confidentiality, integrity, and availability of data-in-use are protected",
	"PR.IR-01": "Networks and environments are protected from unauthorized logical access and usage",
	"PR.IR-03": "Mechanisms are implemented to achieve resilience requirements in normal and adverse situations",
	"PR.PS-01": "Configuration management practices are established and applied",
	"PR.PS-02": "Software is maintained, replaced, and removed commensurate with risk",
	"PR.PS-04": "Log records are generated and made available for continuous monitoring",
	"PR.PS-05": "Installation and execution of unauthorized software are prevented",
}

// sp80053Controls holds the control names from the NIST OSCAL catalog.
var sp80053Controls = map[string]string{
	"AC-3":    "Access Enforcement",
	"AC-4":    "Information Flow Enforcement",
	"AC-6":    "Least Privilege",
	"AU-12":   "Audit Record Generation",
	"CM-2":    "Baseline Configuration",
	"CM-6":    "Configuration Settings",
	"CM-7":    "Least Functionality",
	"CM-7(2)": "Least Functionality | Prevent Program Execution",
	"IA-5":    "Authenticator Management",
	"IA-5(7)": "Authenticator Management | No Embedded Unencrypted Static Authenticators",
	"IA-9":    "Service Identification and Authentication",
	"SC-4":    "Information in Shared System Resources",
	"SC-6":    "Resource Availability",
	"SC-7":    "Boundary Protection",
	"SC-8":    "Transmission Confidentiality and Integrity",
	"SC-39":   "Process Isolation",
	"SI-2":    "Flaw Remediation",
	"SI-7":    "Software, Firmware, and Information Integrity",
}

// csfControls links each outcome to the mapped controls that support it. The
// links follow NIST's own CSF 2.0 to SP 800-53 Rev. 5.2.0 reference in CPRT,
// except IA-5(7), which Ammit adds where NIST lists its base control IA-5.
var csfControls = map[string][]string{
	"ID.RA-09": {"SI-7"},
	"PR.AA-01": {"IA-5", "IA-5(7)"},
	"PR.AA-03": {"IA-9"},
	"PR.AA-05": {"AC-3", "AC-6"},
	"PR.DS-02": {"SC-7", "SC-8", "SI-7"},
	"PR.DS-10": {"SC-4", "SC-39"},
	"PR.IR-01": {"AC-4", "SC-7"},
	"PR.IR-03": {"SC-6"},
	"PR.PS-01": {"CM-2", "CM-6", "CM-7"},
	"PR.PS-02": {"SI-2"},
	"PR.PS-04": {"AU-12"},
	"PR.PS-05": {"CM-7(2)"},
}

// nistMappings relates rules first to CSF 2.0 outcomes and then to the SP
// 800-53 controls behind those outcomes. The pairing is Ammit's own judgement.
var nistMappings = []struct {
	rules    []string
	outcomes []string
	controls []string
}{
	{
		rules:    []string{"AMMIT-PRIV-001", "AMMIT-PRIV-002", "AMMIT-CAP-001", "AMMIT-CAP-002", "AMMIT-CAP-003", "AMMIT-CAP-004", "AMMIT-DEV-001", "AMMIT-DEV-002", "AMMIT-DEV-003", "AMMIT-DEV-004", "AMMIT-DEV-005", "AMMIT-K8S-006", "AMMIT-K8S-007"},
		outcomes: []string{"PR.AA-05", "PR.PS-01"},
		controls: []string{"AC-6", "CM-7"},
	},
	{
		rules:    []string{"AMMIT-USER-001", "AMMIT-USER-002"},
		outcomes: []string{"PR.AA-05"},
		controls: []string{"AC-6"},
	},
	{
		rules:    []string{"AMMIT-MOUNT-001", "AMMIT-K8S-005"},
		outcomes: []string{"PR.AA-05"},
		controls: []string{"AC-3", "AC-6"},
	},
	{
		rules:    []string{"AMMIT-MOUNT-010"},
		outcomes: []string{"PR.PS-01"},
		controls: []string{"CM-6", "CM-7"},
	},
	{
		rules:    []string{"AMMIT-MOUNT-011"},
		outcomes: []string{"PR.AA-01", "PR.AA-05"},
		controls: []string{"IA-5", "AC-6"},
	},
	{
		rules:    []string{"AMMIT-FS-001"},
		outcomes: []string{"PR.PS-01", "PR.PS-05"},
		controls: []string{"CM-7", "CM-7(2)"},
	},
	{
		rules:    []string{"AMMIT-FS-002", "AMMIT-SECOPT-003", "AMMIT-SECOPT-004", "AMMIT-SECOPT-005", "AMMIT-SECOPT-007"},
		outcomes: []string{"PR.AA-05", "PR.PS-01"},
		controls: []string{"AC-3", "CM-6"},
	},
	{
		rules:    []string{"AMMIT-SECOPT-001", "AMMIT-SECOPT-008", "AMMIT-NS-005", "AMMIT-HOST-001", "AMMIT-HOST-002", "AMMIT-K8S-002"},
		outcomes: []string{"PR.AA-05", "PR.PS-01"},
		controls: []string{"AC-6", "CM-6"},
	},
	{
		rules:    []string{"AMMIT-SECOPT-002", "AMMIT-K8S-003", "AMMIT-HOST-004"},
		outcomes: []string{"PR.PS-01", "PR.DS-10"},
		controls: []string{"CM-7", "SC-39"},
	},
	{
		rules:    []string{"AMMIT-SECOPT-006", "AMMIT-NS-003", "AMMIT-NS-006", "AMMIT-RT-001", "AMMIT-HOST-003", "AMMIT-HOST-005", "AMMIT-K8S-008", "AMMIT-K8S-009"},
		outcomes: []string{"PR.PS-01"},
		controls: []string{"CM-6"},
	},
	{
		rules:    []string{"AMMIT-HOST-006", "AMMIT-HOST-008"},
		outcomes: []string{"PR.PS-01"},
		controls: []string{"CM-7"},
	},
	{
		rules:    []string{"AMMIT-NS-001", "AMMIT-NS-007", "AMMIT-K8S-004"},
		outcomes: []string{"PR.PS-01", "PR.DS-10"},
		controls: []string{"CM-6", "SC-39"},
	},
	{
		rules:    []string{"AMMIT-NS-002", "AMMIT-NS-008"},
		outcomes: []string{"PR.PS-01", "PR.DS-10"},
		controls: []string{"CM-6", "SC-4"},
	},
	{
		rules:    []string{"AMMIT-NET-001", "AMMIT-NET-002", "AMMIT-NET-003", "AMMIT-NET-006"},
		outcomes: []string{"PR.IR-01", "PR.PS-01"},
		controls: []string{"SC-7", "CM-7"},
	},
	{
		rules:    []string{"AMMIT-NET-004", "AMMIT-NET-005"},
		outcomes: []string{"PR.IR-01"},
		controls: []string{"AC-4", "SC-7"},
	},
	{
		rules:    []string{"AMMIT-RES-001", "AMMIT-RES-002", "AMMIT-RES-003", "AMMIT-RES-004", "AMMIT-RES-005", "AMMIT-HOST-010"},
		outcomes: []string{"PR.IR-03"},
		controls: []string{"SC-6"},
	},
	{
		rules:    []string{"AMMIT-LOG-001"},
		outcomes: []string{"PR.PS-04"},
		controls: []string{"AU-12"},
	},
	{
		rules:    []string{"AMMIT-ENV-001", "AMMIT-ENV-002", "AMMIT-CMD-001"},
		outcomes: []string{"PR.AA-01"},
		controls: []string{"IA-5(7)"},
	},
	{
		rules:    []string{"AMMIT-ENV-003"},
		outcomes: []string{"PR.AA-01"},
		controls: []string{"IA-5"},
	},
	{
		rules:    []string{"AMMIT-K8S-001"},
		outcomes: []string{"PR.AA-01", "PR.AA-05"},
		controls: []string{"IA-5", "AC-6"},
	},
	{
		rules:    []string{"AMMIT-ENV-004"},
		outcomes: []string{"PR.DS-02"},
		controls: []string{"SC-8"},
	},
	{
		rules:    []string{"AMMIT-ENV-005"},
		outcomes: []string{"PR.AA-03", "PR.DS-02"},
		controls: []string{"IA-9", "SC-8"},
	},
	{
		rules:    []string{"AMMIT-HOST-009"},
		outcomes: []string{"PR.AA-03", "PR.DS-02", "PR.IR-01"},
		controls: []string{"IA-9", "SC-8", "SC-7"},
	},
	{
		rules:    []string{"AMMIT-CMD-002", "AMMIT-ENV-006"},
		outcomes: []string{"PR.AA-03", "PR.PS-01"},
		controls: []string{"IA-9", "CM-7"},
	},
	{
		rules:    []string{"AMMIT-CMD-003"},
		outcomes: []string{"ID.RA-09", "PR.PS-05"},
		controls: []string{"SI-7", "CM-7(2)"},
	},
	{
		rules:    []string{"AMMIT-IMG-001"},
		outcomes: []string{"ID.RA-09", "PR.PS-01"},
		controls: []string{"SI-7", "CM-2"},
	},
	{
		rules:    []string{"AMMIT-IMG-002"},
		outcomes: []string{"ID.RA-09"},
		controls: []string{"SI-7"},
	},
	{
		rules:    []string{"AMMIT-IMG-003"},
		outcomes: []string{"PR.PS-02"},
		controls: []string{"SI-2"},
	},
	{
		rules:    []string{"AMMIT-HOST-007"},
		outcomes: []string{"ID.RA-09", "PR.DS-02"},
		controls: []string{"SI-7", "SC-8"},
	},
}

var nistByRule = func() map[string][]Mapping {
	out := map[string][]Mapping{}
	for _, group := range nistMappings {
		for _, rule := range group.rules {
			for _, outcome := range group.outcomes {
				out[rule] = append(out[rule], Mapping{
					Standard: csfStandard, Version: csfVersion, Control: outcome,
					Confidence: ConfidenceMedium, Note: csfOutcomes[outcome] + ".",
				})
			}
			for _, control := range group.controls {
				out[rule] = append(out[rule], Mapping{
					Standard: sp80053, Version: sp80053Release, Control: control,
					Confidence: ConfidenceMedium, Note: sp80053Controls[control] + ".",
				})
			}
		}
	}
	return out
}()

// Outcome groups the rules and controls that relate to one CSF subcategory.
type Outcome struct {
	ID, Text string
	Controls []string
	Rules    []string
}

// CSFOutcomes lists the related CSF subcategories in ID order.
func CSFOutcomes() []Outcome {
	out := make([]Outcome, 0, len(csfOutcomes))
	for id, text := range csfOutcomes {
		outcome := Outcome{ID: id, Text: text}
		for _, group := range nistMappings {
			if slices.Contains(group.outcomes, id) {
				outcome.Rules = append(outcome.Rules, group.rules...)
			}
		}
		slices.Sort(outcome.Rules)
		outcome.Controls = append(outcome.Controls, csfControls[id]...)
		out = append(out, outcome)
	}
	slices.SortFunc(out, func(a, b Outcome) int { return strings.Compare(a.ID, b.ID) })
	return out
}
