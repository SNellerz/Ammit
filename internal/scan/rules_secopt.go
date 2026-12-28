package scan

import "strings"

func init() {
	registerRule(Rule{
		ID: "AMMIT-FS-001", Name: "read_only_rootfs", Title: "Read-only root filesystem",
		Area: "FS", Severity: SeverityLow,
		Description: "Checks whether the container's root filesystem is writable.",
		Rationale:   "A read-only root filesystem limits persistence and prevents tampering with system files after a compromise.",
		References:  []string{"https://docs.docker.com/engine/containers/run/#read-only"},
		Remediation: Remediation{Text: "Use a read-only root filesystem and explicit tmpfs mounts or volumes for required writes.", DockerRun: "add --read-only"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			if t.Inspection.HostConfig.ReadonlyRootfs {
				return []Finding{pass(r, "Root filesystem is read-only.")}
			}
			return []Finding{fail(r, "Root filesystem is writable.", map[string]any{"read_only": false})}
		},
	})

	registerRule(Rule{
		ID: "AMMIT-SECOPT-001", Name: "no_new_privileges", Title: "no-new-privileges",
		Area: "SECOPT", Severity: SeverityLow,
		Description: "Checks whether setuid and file capability escalation are blocked with no-new-privileges.",
		Rationale:   "Without no-new-privileges, setuid executables can grant a compromised process additional privileges.",
		References:  []string{"https://docs.docker.com/engine/containers/run/#security-configuration"},
		Remediation: Remediation{Text: "Enable no-new-privileges.", DockerRun: "add --security-opt no-new-privileges"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			enabled, _ := securityOption(t, "no-new-privileges")
			if enabled {
				return []Finding{pass(r, "Set; setuid binaries cannot escalate.")}
			}
			return []Finding{fail(r, "no-new-privileges is not enabled.", map[string]any{"no_new_privileges": false})}
		},
	})

	registerRule(Rule{
		ID: "AMMIT-SECOPT-002", Name: "seccomp_disabled", Title: "Seccomp disabled",
		Area: "SECOPT", Severity: SeverityHigh,
		Description: "Checks for an explicitly unconfined seccomp profile.",
		Rationale:   "Disabling seccomp exposes the workload to the full kernel syscall surface.",
		References:  []string{"https://docs.docker.com/engine/security/seccomp/"},
		Remediation: Remediation{Text: "Remove seccomp=unconfined or provide a narrowly scoped seccomp profile.", DockerRun: "remove --security-opt seccomp=unconfined"},
		Evaluate: securityOptFailure("seccomp", "unconfined",
			"seccomp=unconfined removes the default syscall filter, exposing the full kernel syscall surface."),
	})

	registerRule(Rule{
		ID: "AMMIT-SECOPT-003", Name: "apparmor_disabled", Title: "AppArmor disabled",
		Area: "SECOPT", Severity: SeverityHigh,
		Description: "Checks for an explicitly unconfined AppArmor profile.",
		Rationale:   "Disabling AppArmor removes mandatory access controls around files, capabilities, and network access.",
		References:  []string{"https://docs.docker.com/engine/security/apparmor/"},
		Remediation: Remediation{Text: "Remove apparmor=unconfined and use Docker's default or a workload-specific profile.", DockerRun: "remove --security-opt apparmor=unconfined"},
		Evaluate: securityOptFailure("apparmor", "unconfined",
			"apparmor=unconfined removes the default mandatory access control profile."),
	})

	registerRule(Rule{
		ID: "AMMIT-SECOPT-004", Name: "selinux_labeling_disabled", Title: "SELinux labeling disabled",
		Area: "SECOPT", Severity: SeverityMedium,
		Description: "Checks for disabled SELinux container labeling or the unconfined spc_t type.",
		Rationale:   "Disabling SELinux labels removes host-enforced isolation policy between the container and protected resources.",
		References:  []string{"https://docs.docker.com/engine/security/selinux/"},
		Remediation: Remediation{Text: "Remove label=disable or label=type:spc_t and apply an appropriate SELinux label.", DockerRun: "remove --security-opt label=disable"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if out := securityOptFailure("label", "disable",
				"label=disable turns off SELinux separation for this container.")(t, r); len(out) > 0 {
				return out
			}
			return securityOptFailure("label", "type:spc_t",
				"SELinux type spc_t runs the container unconfined.")(t, r)
		},
	})

	registerRule(Rule{
		ID: "AMMIT-SECOPT-005", Name: "system_paths_unconfined", Title: "Masked system paths unconfined",
		Area: "SECOPT", Severity: SeverityHigh,
		Description: "Checks for unmasked default /proc and /sys paths.",
		Rationale:   "Unmasking runtime system paths exposes kernel information and control files that Docker normally protects.",
		References:  []string{"https://docs.docker.com/engine/containers/run/#security-configuration"},
		Remediation: Remediation{Text: "Remove systempaths=unconfined and retain Docker's masked paths.", DockerRun: "remove --security-opt systempaths=unconfined"},
		Evaluate: securityOptFailure("systempaths", "unconfined",
			"systempaths=unconfined unmasks sensitive /proc and /sys paths inside the container."),
	})
}

func securityOption(t *Target, key string) (enabled bool, value string) {
	if t == nil || t.Inspection == nil {
		return false, ""
	}
	for _, option := range t.Inspection.HostConfig.SecurityOpt {
		optionKey, optionValue := splitSecurityOpt(option)
		if optionKey == key {
			return optionValue == "" || strings.EqualFold(optionValue, "true"), optionValue
		}
	}
	return false, ""
}

func securityOptFailure(key, dangerousValue, detail string) func(*Target, *Rule) []Finding {
	return func(t *Target, r *Rule) []Finding {
		if t == nil || t.Inspection == nil {
			return nil
		}
		for _, option := range t.Inspection.HostConfig.SecurityOpt {
			optionKey, value := splitSecurityOpt(option)
			if optionKey == key && strings.EqualFold(value, dangerousValue) {
				return []Finding{fail(r, detail, map[string]any{"option": key, "value": value})}
			}
		}
		return nil
	}
}
