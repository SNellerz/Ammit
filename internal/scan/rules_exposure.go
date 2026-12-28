package scan

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/SNellerz/Ammit/internal/snapshot"
)

// tlsBypass lists variables that turn off certificate checks in common tools.
// An empty list of values means that setting the variable at all is enough.
var tlsBypass = map[string][]string{
	"NODE_TLS_REJECT_UNAUTHORIZED": {"0"},
	"PYTHONHTTPSVERIFY":            {"0"},
	"GIT_SSL_NO_VERIFY":            {},
	"NPM_CONFIG_STRICT_SSL":        {"false"},
	"VAULT_SKIP_VERIFY":            {"1", "t", "true"},
}

// runtimeOptions are variables whose value a language runtime reads as flags.
var runtimeOptions = map[string]bool{
	"NODE_OPTIONS": true, "JAVA_TOOL_OPTIONS": true, "JDK_JAVA_OPTIONS": true, "_JAVA_OPTIONS": true,
}

// credentialPaths are files and directories that hold a person's or a tool's
// credentials, wherever the home directory is.
var credentialPaths = map[string]string{
	".ssh": "SSH keys", ".aws": "AWS credentials", ".azure": "Azure credentials",
	".config/gcloud": "Google Cloud credentials", ".kube": "Kubernetes credentials",
	".docker": "registry credentials", ".docker/config.json": "registry credentials",
	".gnupg": "GnuPG keys", ".netrc": "network credentials", ".git-credentials": "Git credentials",
	".npmrc": "npm credentials", ".pypirc": "PyPI credentials", ".vault-token": "a Vault token",
}

var (
	// These match a listener bound to every interface. A bare port is left out
	// because the tools bind it to loopback, or did so only in old versions.
	debugListeners = []struct {
		name    string
		pattern *regexp.Regexp
	}{
		{"Node.js inspector", regexp.MustCompile(`--inspect(?:-brk|-wait)?=(?:0\.0\.0\.0|\[::\])(?:[:\s"']|$)`)},
		{"Java debug wire protocol", regexp.MustCompile(`(?:-agentlib:|-Xrun)jdwp[=:]\S*address=(?:\*|0\.0\.0\.0|\[::\]):`)},
		{"Python debugpy", regexp.MustCompile(`debugpy\b.*--listen[= ](?:0\.0\.0\.0|\[::\]):`)},
		{"Delve", regexp.MustCompile(`\bdlv\b.*--listen[= ](?:0\.0\.0\.0|\[::\])?:\d`)},
	}
	remoteScript = regexp.MustCompile(
		`\b(?:curl|wget)\b(?:[^|;&]|&[^&])*\|\s*(?:sudo\s+)?(?:[^\s|]*/)?(?:ba|da|z|a)?sh\b` +
			`|\b(?:ba|da|z|a)?sh\s+-\w*c\s+["']?(?:\$\(|` + "`" + `)\s*(?:curl|wget)\b` +
			`|\b(?:ba|da|z|a)?sh\s+<\(\s*(?:curl|wget)\b`)
)

func init() {
	registerRule(Rule{
		ID: "AMMIT-PRIV-002", Name: "privileged_lifecycle_hook", Title: "Privileged lifecycle hook",
		Area: "PRIV", Severity: SeverityHigh, Sources: []snapshot.SourceKind{snapshot.SourceCompose},
		Description: "Checks Compose pre_start, post_start, and pre_stop hooks for privileged access.",
		Rationale:   "A privileged hook has full host capabilities even when the service itself is unprivileged.",
		References:  []string{"https://github.com/compose-spec/compose-spec/blob/main/spec.md#post_start"},
		Remediation: Remediation{Text: "Remove privileged from the hook, or do the work at image build time."},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			if len(w.PrivilegedHooks) == 0 {
				return []Finding{pass(r, "No lifecycle hook is privileged.")}
			}
			return []Finding{fail(r, "Privileged lifecycle hooks: "+strings.Join(w.PrivilegedHooks, ", ")+".", map[string]any{"hooks": w.PrivilegedHooks})}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-CMD-002", Name: "debug_listener_command", Title: "Remote debugger enabled by the command",
		Area: "CMD", Severity: SeverityHigh,
		Description: "Checks the command line for Node.js, Java, Python, and Go debuggers that listen on every interface.",
		Rationale:   "These debug protocols have no authentication, so anyone who can connect can run code in the container.",
		References:  []string{"https://nodejs.org/en/learn/getting-started/debugging"},
		Remediation: Remediation{Text: "Remove the debug option, or bind it to loopback and connect through a tunnel."},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			if name := debugListener(strings.Join(w.Command, " ")); name != "" {
				return []Finding{fail(r, name+" listens on every interface.", map[string]any{"debugger": name})}
			}
			return []Finding{pass(r, "No recognised debugger listens on every interface.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-CMD-003", Name: "remote_script_at_start", Title: "Remote script executed at start",
		Area: "CMD", Severity: SeverityMedium,
		Description: "Checks for a command that downloads a script and pipes it straight into a shell.",
		Rationale:   "The code that runs is outside the image, so it is not pinned or scanned and can change between restarts.",
		References:  []string{"https://slsa.dev/spec/v1.0/threats-overview"},
		Remediation: Remediation{Text: "Install the software in the image from a pinned, verified source."},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			if remoteScript.MatchString(strings.Join(w.Command, " ")) {
				return []Finding{fail(r, "The command downloads a script and runs it in a shell.", map[string]any{"location": "command"})}
			}
			return []Finding{pass(r, "The command does not pipe a download into a shell.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-ENV-004", Name: "tls_verification_disabled", Title: "TLS verification disabled by environment",
		Area: "ENV", Severity: SeverityMedium,
		Description: "Checks for variables that turn off certificate checks in Node.js, Python, Git, npm, or Vault.",
		Rationale:   "Without certificate checks, anyone on the network path can read or change the traffic.",
		References: []string{
			"https://nodejs.org/api/cli.html#node_tls_reject_unauthorizedvalue",
			"https://git-scm.com/docs/git#Documentation/git.txt-GITSSLNOVERIFY",
		},
		Remediation: Remediation{Text: "Remove the variable and add the required CA certificate instead."},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			var out []Finding
			for _, value := range w.Environment {
				if disablesTLS(value.Key, value.Value) {
					out = append(out, fail(r, value.Key+" turns off certificate checks.", map[string]any{"key": value.Key}))
				}
			}
			if len(out) == 0 {
				return []Finding{pass(r, "No recognised variable turns off certificate checks.")}
			}
			sortFindings(out)
			return out
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-ENV-005", Name: "unprotected_engine_endpoint", Title: "Engine API used without TLS",
		Area: "ENV", Severity: SeverityHigh,
		Description: "Checks DOCKER_HOST for a TCP endpoint used without DOCKER_TLS_VERIFY.",
		Rationale:   "An engine that accepts this connection gives the same control to anyone else who can reach it.",
		References:  []string{"https://docs.docker.com/engine/security/protect-access/"},
		Remediation: Remediation{Text: "Use SSH or mutual TLS for the engine, or remove engine access from the container."},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			endpoint, verified := "", false
			for _, value := range w.Environment {
				switch value.Key {
				case "DOCKER_HOST":
					endpoint = strings.ToLower(strings.TrimSpace(value.Value))
				case "DOCKER_TLS_VERIFY":
					verified = value.Value != ""
				}
			}
			if !verified && (strings.HasPrefix(endpoint, "tcp://") || strings.HasPrefix(endpoint, "http://")) {
				return []Finding{fail(r, "DOCKER_HOST selects a TCP endpoint and DOCKER_TLS_VERIFY is not set.", map[string]any{"key": "DOCKER_HOST"})}
			}
			return []Finding{pass(r, "No unprotected engine endpoint is configured.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-ENV-006", Name: "debug_listener_environment", Title: "Remote debugger enabled by environment",
		Area: "ENV", Severity: SeverityHigh,
		Description: "Checks NODE_OPTIONS and the Java option variables for debuggers that listen on every interface.",
		Rationale:   "These debug protocols have no authentication, so anyone who can connect can run code in the container.",
		References:  []string{"https://nodejs.org/en/learn/getting-started/debugging"},
		Remediation: Remediation{Text: "Remove the debug option, or bind it to loopback and connect through a tunnel."},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			var out []Finding
			for _, value := range w.Environment {
				if !runtimeOptions[value.Key] {
					continue
				}
				if name := debugListener(value.Value); name != "" {
					out = append(out, fail(r, value.Key+" starts the "+name+" on every interface.", map[string]any{"key": value.Key, "debugger": name}))
				}
			}
			if len(out) == 0 {
				return []Finding{pass(r, "No runtime option variable starts a debugger on every interface.")}
			}
			sortFindings(out)
			return out
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-MOUNT-011", Name: "host_credentials_mounted", Title: "Host credentials mounted",
		Area: "MOUNT", Severity: SeverityHigh,
		Description: "Checks bind mounts for SSH, cloud, Kubernetes, registry, and package-manager credentials.",
		Rationale:   "A compromised container can use these credentials against other systems, even when the mount is read-only.",
		References:  []string{"https://docs.docker.com/engine/storage/bind-mounts/"},
		Remediation: Remediation{Text: "Remove the mount and give the workload its own short-lived, narrowly scoped credential.", DockerRun: "remove --mount or -v for the credential path"},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			var out []Finding
			for _, mount := range w.Mounts {
				if mount.Type != "" && mount.Type != "bind" {
					continue
				}
				if kind := credentialMount(mount.Source); kind != "" {
					out = append(out, fail(r, mount.Source+" exposes "+kind+" at "+mount.Destination+".",
						map[string]any{"source": mount.Source, "destination": mount.Destination, "read_only": mount.ReadOnly}))
				}
			}
			if len(out) == 0 {
				return []Finding{pass(r, "No recognised credential path is mounted from the host.")}
			}
			sortFindings(out)
			return out
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-NS-008", Name: "shareable_ipc_namespace", Title: "Shareable IPC namespace",
		Area: "NS", Severity: SeverityLow,
		// Podman is excluded because shareable is its default.
		Sources:     []snapshot.SourceKind{snapshot.SourceDocker, snapshot.SourceCompose},
		Description: "Checks whether other containers may join the container's IPC namespace.",
		Rationale:   "A container that joins can read and change this container's shared memory.",
		References:  []string{"https://docs.docker.com/reference/cli/docker/container/run/#ipc"},
		Remediation: Remediation{Text: "Use a private IPC namespace unless another container needs shared memory.", DockerRun: "use --ipc=private"},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			if w.Namespaces["ipc"] == "shareable" {
				return []Finding{fail(r, "Other containers can join the IPC namespace.", map[string]any{"ipc_mode": "shareable"})}
			}
			return []Finding{pass(r, "The IPC namespace is not shareable.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-RES-005", Name: "oom_score_lowered", Title: "Protected from the OOM killer",
		Area: "RES", Severity: SeverityLow,
		// Kubernetes sets negative scores itself, so only these sources show intent.
		Sources: []snapshot.SourceKind{
			snapshot.SourceDocker, snapshot.SourcePodman, snapshot.SourceCompose,
		},
		Description: "Checks for a negative OOM score adjustment.",
		Rationale:   "When memory runs out, the kernel then prefers to kill host services or other containers.",
		References:  []string{"https://docs.docker.com/engine/containers/resource_constraints/#memory"},
		Remediation: Remediation{Text: "Remove the negative adjustment and set a memory limit instead.", DockerRun: "remove --oom-score-adj"},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			if score := w.Resources.OOMScoreAdjust; score < 0 {
				return []Finding{fail(r, fmt.Sprintf("OOM score adjustment is %d.", score), map[string]any{"oom_score_adj": score})}
			}
			return []Finding{pass(r, "The OOM score is not lowered.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-SECOPT-008", Name: "writable_cgroups", Title: "Writable cgroups",
		Area: "SECOPT", Severity: SeverityMedium,
		Description: "Checks for the writable-cgroups security option.",
		Rationale:   "Writable cgroup files let the container manage its own control groups, which are normally read-only.",
		References:  []string{"https://github.com/moby/moby/blob/master/daemon/daemon_unix.go"},
		Remediation: Remediation{Text: "Remove writable-cgroups unless the workload is a reviewed container manager.", DockerRun: "remove --security-opt writable-cgroups=true"},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			for _, option := range w.SecurityOptions {
				key, value := splitSecurityOpt(option)
				if key == "writable-cgroups" && (value == "" || truthy(value)) {
					return []Finding{fail(r, "The cgroup filesystem is mounted writable.", map[string]any{"option": key})}
				}
			}
			return []Finding{pass(r, "Writable cgroups are not requested.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-K8S-007", Name: "privileged_sibling_container", Title: "Privileged container in the same Pod",
		Area: "K8S", Severity: SeverityMedium, Sources: kubernetesOnly,
		Description: "Checks the other containers in the Pod, including init and ephemeral containers, for privileged mode.",
		Rationale:   "Containers in a Pod share its network and often its volumes, so a privileged neighbour weakens them all.",
		References:  []string{podSecurity},
		Remediation: Remediation{Text: "Remove privileged mode from the other container, or move it to its own Pod."},
		Evaluate: kubernetesRule(func(k *snapshot.KubernetesWorkload, r *Rule) []Finding {
			if len(k.PrivilegedSiblings) == 0 {
				return []Finding{pass(r, "No other container in the Pod is privileged.")}
			}
			return []Finding{fail(r, "Privileged containers in the same Pod: "+strings.Join(k.PrivilegedSiblings, ", ")+".", map[string]any{"containers": k.PrivilegedSiblings})}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-K8S-008", Name: "default_namespace", Title: "Pod runs in the default namespace",
		Area: "K8S", Severity: SeverityLow, Sources: kubernetesOnly,
		Description: "Checks whether the Pod runs in the namespace named default.",
		Rationale:   "Policies, quotas, and permissions apply per namespace, and unrelated workloads tend to collect in default.",
		References:  []string{"https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/"},
		Remediation: Remediation{Text: "Run the workload in a namespace of its own with suitable policies."},
		Evaluate: kubernetesRule(func(k *snapshot.KubernetesWorkload, r *Rule) []Finding {
			if k.Namespace == "default" {
				return []Finding{fail(r, "Pod runs in the default namespace.", map[string]any{"namespace": k.Namespace})}
			}
			return []Finding{pass(r, "Pod does not run in the default namespace.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-K8S-009", Name: "control_plane_toleration", Title: "Pod tolerates control-plane nodes",
		Area: "K8S", Severity: SeverityLow, Sources: kubernetesOnly,
		Description: "Checks for a toleration that lets the Pod run on nodes with the control-plane taint.",
		Rationale:   "A container that escapes on a control-plane node can reach cluster credentials and state.",
		References:  []string{"https://kubernetes.io/docs/concepts/scheduling-eviction/taint-and-toleration/"},
		Remediation: Remediation{Text: "Remove the toleration, or name only the taints that the workload needs."},
		Evaluate: kubernetesRule(func(k *snapshot.KubernetesWorkload, r *Rule) []Finding {
			if k.ControlPlaneToleration {
				return []Finding{fail(r, "Pod can be scheduled on control-plane nodes.", map[string]any{"control_plane_toleration": true})}
			}
			return []Finding{pass(r, "Pod does not tolerate the control-plane taint.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-HOST-010", Name: "resource_limits_unenforced", Title: "Resource limits cannot be enforced",
		Area: "HOST", Severity: SeverityMedium,
		Description: "Checks daemon warnings for missing memory or CPU limit support.",
		Rationale:   "Containers can show a configured limit that the kernel does not apply.",
		References:  []string{"https://docs.docker.com/engine/containers/resource_constraints/"},
		Remediation: Remediation{Text: "Enable the memory and CPU cgroup controllers; rootless mode needs systemd and cgroup v2."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection != nil || t.Info == nil {
				return nil
			}
			var missing []string
			for _, limit := range []struct{ marker, name string }{
				{"No memory limit support", "memory"},
				{"No cpu cfs quota support", "cpu"},
				{"rootless-mode without cgroups", "all"},
			} {
				for _, warning := range t.Info.Warnings {
					if strings.Contains(warning, limit.marker) {
						missing = append(missing, limit.name)
						break
					}
				}
			}
			if len(missing) == 0 {
				return []Finding{pass(r, "Daemon reports support for memory and CPU limits.")}
			}
			return []Finding{fail(r, "Daemon cannot enforce these limits: "+strings.Join(missing, ", ")+".", map[string]any{"limits": missing})}
		},
	})
}

func debugListener(text string) string {
	for _, listener := range debugListeners {
		if listener.pattern.MatchString(text) {
			return listener.name
		}
	}
	return ""
}

func disablesTLS(key, value string) bool {
	bad, known := tlsBypass[strings.ToUpper(key)]
	if !known {
		return false
	}
	if len(bad) == 0 {
		return true
	}
	for _, candidate := range bad {
		if strings.EqualFold(strings.TrimSpace(value), candidate) {
			return true
		}
	}
	return false
}

// credentialMount describes the credentials at a host path or in one of its
// parent directories, or returns "" when the path is not recognised.
func credentialMount(source string) string {
	clean := path.Clean(strings.ReplaceAll(source, `\`, "/"))
	if EngineSocket(clean) {
		return "" // AMMIT-MOUNT-001 reports engine sockets.
	}
	for current := clean; current != "/" && current != "."; current = path.Dir(current) {
		base := path.Base(current)
		if kind := credentialPaths[base]; kind != "" {
			return kind
		}
		if kind := credentialPaths[path.Base(path.Dir(current))+"/"+base]; kind != "" {
			return kind
		}
	}
	return ""
}

func truthy(value string) bool {
	switch strings.ToLower(value) {
	case "1", "t", "true":
		return true
	default:
		return false
	}
}
