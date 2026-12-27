package scan

import (
	"sort"
	"strings"
)

func init() {
	registerRule(Rule{
		ID: "AMMIT-CAP-001", Name: "all_capabilities_added", Title: "Adds all capabilities",
		Area: "CAP", Severity: SeverityCritical,
		Description: "Checks for CAP_SYS_ADMIN, CAP_ALL, or the equivalent addition of every Linux capability.",
		Rationale:   "Adding all capabilities is effectively privileged mode and removes a primary container isolation boundary.",
		References:  []string{"https://docs.docker.com/engine/security/#linux-kernel-capabilities"},
		Remediation: Remediation{Text: "Remove --cap-add ALL and add only capabilities explicitly required.", DockerRun: "remove --cap-add ALL"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			for _, capName := range t.Inspection.HostConfig.CapAdd {
				name := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(capName)), "CAP_")
				if name == "ALL" {
					return []Finding{fail(r, "--cap-add ALL grants every Linux capability.", map[string]any{"capability": name})}
				}
			}
			return nil
		},
	})

	registerRule(Rule{
		ID: "AMMIT-CAP-002", Name: "dangerous_capability_added", Title: "Dangerous capability added",
		Area: "CAP", Severity: SeverityHigh,
		Description: "Checks for added Linux capabilities that can materially affect the host.",
		Rationale:   "Administrative, tracing, module, raw I/O, reboot, and BPF capabilities substantially widen the kernel attack surface.",
		References:  []string{"https://man7.org/linux/man-pages/man7/capabilities.7.html"},
		Remediation: Remediation{Text: "Remove unnecessary dangerous capabilities; add only the minimum capability the service needs.", DockerRun: "remove --cap-add <capability>"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			names := append([]string(nil), t.Inspection.HostConfig.CapAdd...)
			sort.Strings(names)
			var out []Finding
			for _, capName := range names {
				name := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(capName)), "CAP_")
				if reason, bad := dangerousCaps[name]; bad {
					out = append(out, fail(r, "Added capability "+name+" — "+reason+".", map[string]any{"capability": name, "impact": reason}))
				}
			}
			return out
		},
	})

	registerRule(Rule{
		ID: "AMMIT-CAP-003", Name: "drop_all_capabilities", Title: "Capability hardening",
		Area: "CAP", Severity: SeverityLow,
		Description: "Checks whether the container drops all capabilities before adding required exceptions.",
		Rationale:   "Starting from no capabilities applies least privilege to the container's Linux process.",
		References:  []string{"https://docs.docker.com/engine/security/#linux-kernel-capabilities"},
		Remediation: Remediation{Text: "Drop all capabilities and add back only individually required capabilities.", DockerRun: "add --cap-drop ALL"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			for _, dropped := range t.Inspection.HostConfig.CapDrop {
				if strings.EqualFold(strings.TrimPrefix(strings.TrimSpace(dropped), "CAP_"), "ALL") {
					return []Finding{pass(r, "Drops ALL capabilities (good baseline).")}
				}
			}
			return []Finding{fail(r, "Container does not drop ALL capabilities.", map[string]any{"cap_drop": t.Inspection.HostConfig.CapDrop})}
		},
	})
}
