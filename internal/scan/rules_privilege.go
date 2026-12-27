package scan

import "strings"

func init() {
	registerRule(Rule{
		ID: "AMMIT-PRIV-001", Name: "privileged_mode", Title: "Privileged mode",
		Area: "PRIV", Severity: SeverityCritical,
		Description: "Checks whether the container runs with Docker privileged mode enabled.",
		Rationale:   "Privileged mode grants near-unrestricted host capabilities and device access, making container escape likely to compromise the host.",
		References: []string{
			"https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities",
		},
		Remediation: Remediation{
			Text:      "Remove privileged mode and grant only the capabilities and devices the workload requires.",
			DockerRun: "remove --privileged",
		},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			if t.Inspection.HostConfig.Privileged {
				return []Finding{fail(r, "Container runs --privileged: it has nearly all host capabilities and device access.", map[string]any{"privileged": true})}
			}
			return []Finding{pass(r, "Not privileged.")}
		},
	})

	registerRule(Rule{
		ID: "AMMIT-USER-001", Name: "non_root_user", Title: "Runs as root",
		Area: "USER", Severity: SeverityHigh,
		Description: "Checks whether the image or container configuration selects a non-root UID.",
		Rationale:   "A workload running as UID 0 starts with the highest in-container privileges and can turn many container escapes into root access on the host.",
		References: []string{
			"https://docs.docker.com/build/building/best-practices/#user",
		},
		Remediation: Remediation{
			Text:      "Set an unprivileged USER in the image or start the container with a non-root UID.",
			DockerRun: "add --user <uid>:<gid>",
		},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			user := strings.TrimSpace(t.Inspection.Config.User)
			if isRootUser(user) {
				return []Finding{fail(r, "No non-root USER is set; a container escape can inherit root privileges.", map[string]any{"user": user})}
			}
			return []Finding{pass(r, "Runs as non-root user "+user+".")}
		},
	})
}
