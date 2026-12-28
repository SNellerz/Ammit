package scan

import (
	"fmt"
	"sort"
	"strings"

	"github.com/SNellerz/Ammit/internal/snapshot"
)

var (
	kubernetesOnly = []snapshot.SourceKind{snapshot.SourceKubernetes}
	podSecurity    = "https://kubernetes.io/docs/concepts/security/pod-security-standards/"
)

// managementPorts are container ports commonly used by administrative or data
// services that should not face untrusted networks.
var managementPorts = map[string]string{
	"22/tcp": "SSH", "2375/tcp": "Docker API", "2376/tcp": "Docker API", "2379/tcp": "etcd",
	"2380/tcp": "etcd", "3306/tcp": "MySQL", "3389/tcp": "RDP", "5432/tcp": "PostgreSQL",
	"5984/tcp": "CouchDB", "6379/tcp": "Redis", "6443/tcp": "Kubernetes API", "9200/tcp": "Elasticsearch",
	"10250/tcp": "kubelet", "11211/tcp": "Memcached", "11211/udp": "Memcached", "27017/tcp": "MongoDB",
}

// These rules read the normalized workload, so they behave the same for every
// source. Each returns a pass when its evidence was checked and found safe.
func init() {
	registerRule(Rule{
		ID: "AMMIT-USER-002", Name: "root_group_membership", Title: "Runs with the root group",
		Area: "USER", Severity: SeverityLow,
		Description: "Checks whether a non-root user has group 0 or the docker group as a primary or supplementary group.",
		Rationale:   "Files on images and host mounts are often writable by group 0, and the docker group can control the engine.",
		References:  []string{"https://docs.docker.com/reference/cli/docker/container/run/#group-add"},
		Remediation: Remediation{Text: "Run with a dedicated non-zero group and remove root or docker supplementary groups.", DockerRun: "add --user <uid>:<gid>"},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			if isRootUser(w.User) {
				return nil // AMMIT-USER-001 reports the root user.
			}
			var groups []string
			for _, group := range append([]string{w.PrimaryGroup}, w.SupplementalGroups...) {
				if snapshot.PrivilegedGroup(group) {
					groups = append(groups, group)
				}
			}
			if len(groups) == 0 && w.PrimaryGroup == "" {
				return nil // The image decides the group, so this is not a pass.
			}
			if len(groups) == 0 {
				return []Finding{pass(r, "No root or docker group membership is configured.")}
			}
			return []Finding{fail(r, "Non-root user has privileged group membership: "+strings.Join(groups, ", ")+".", map[string]any{"groups": groups})}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-DEV-005", Name: "broad_device_cgroup_rule", Title: "Broad device cgroup rule",
		Area: "DEV", Severity: SeverityHigh,
		Description: "Checks for device cgroup rules that allow reading or writing every device of a type.",
		Rationale:   "A wildcard rule removes the device allow-list, so a process that can create a device node can reach host disks and memory.",
		References: []string{
			"https://docs.docker.com/reference/cli/docker/container/run/#device-cgroup-rule",
			"https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#allowed-device-list",
		},
		Remediation: Remediation{Text: "Allow only the device major and minor numbers the workload needs.", DockerRun: "replace --device-cgroup-rule='c *:* rwm' with a specific rule"},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			var out []Finding
			for _, device := range w.Devices {
				if broadDeviceRule(device.CgroupRule) {
					out = append(out, fail(r, "Device cgroup rule \""+device.CgroupRule+"\" allows access to every matching device.", map[string]any{"rule": device.CgroupRule}))
				}
			}
			if len(out) == 0 {
				return []Finding{pass(r, "No wildcard device cgroup rule grants read or write access.")}
			}
			sortFindings(out)
			return out
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-ENV-002", Name: "credential_in_environment_value", Title: "Credential embedded in an environment value",
		Area: "ENV", Severity: SeverityHigh,
		Description: "Checks variables whose names look harmless for literal credentials in their values, such as a password in a URL.",
		Rationale:   "Connection strings are readable through inspection APIs and process metadata, and are missed by checks on variable names.",
		References:  []string{"https://docs.docker.com/engine/swarm/secrets/"},
		Remediation: Remediation{Text: "Remove the credential from the value and supply it from a mounted secret file."},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			var out []Finding
			for _, value := range w.Environment {
				if value.Credential && !value.Sensitive {
					out = append(out, fail(r, "The value of "+value.Key+" contains a literal credential.", map[string]any{"key": value.Key}))
				}
			}
			if len(out) == 0 {
				return []Finding{pass(r, "No recognised credential format was found in environment values.")}
			}
			sortFindings(out)
			return out
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-ENV-003", Name: "secret_injected_as_environment", Title: "Kubernetes Secret injected as environment",
		Area: "ENV", Severity: SeverityMedium, Sources: kubernetesOnly,
		Description: "Checks for Secret objects exposed through envFrom or valueFrom.",
		Rationale:   "Environment variables are inherited by child processes and often reach logs and crash reports; mounted files do not.",
		References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Kubernetes_Security_Cheat_Sheet.html"},
		Remediation: Remediation{Text: "Mount the Secret as a read-only volume and read it from a file."},
		Evaluate: kubernetesRule(func(k *snapshot.KubernetesWorkload, r *Rule) []Finding {
			if len(k.SecretEnvironment) == 0 {
				return []Finding{pass(r, "No Secret object is injected as environment.")}
			}
			return []Finding{fail(r, "Secret objects are injected as environment: "+strings.Join(k.SecretEnvironment, ", ")+".", map[string]any{"secret_names": k.SecretEnvironment})}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-CMD-001", Name: "credential_in_command_line", Title: "Credential in the command line",
		Area: "CMD", Severity: SeverityHigh,
		Description: "Checks the entrypoint and arguments for literal passwords, tokens, or credential-bearing URLs.",
		Rationale:   "Command lines are visible through inspection APIs and to any process that can read the process table.",
		References:  []string{"https://docs.docker.com/engine/swarm/secrets/"},
		Remediation: Remediation{Text: "Pass a path to a mounted secret file instead of the secret value."},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			if w.CommandCredential {
				return []Finding{fail(r, "The command line contains a literal credential.", map[string]any{"location": "command"})}
			}
			return []Finding{pass(r, "No recognised credential format was found in the command line.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-NET-005", Name: "default_bridge_network", Title: "Default bridge network",
		Area: "NET", Severity: SeverityLow,
		Sources:     []snapshot.SourceKind{snapshot.SourceDocker, snapshot.SourceCompose},
		Description: "Checks whether the container uses Docker's default bridge network.",
		Rationale:   "Unrelated containers on the default bridge can reach each other; Docker does not recommend it for production.",
		References:  []string{"https://docs.docker.com/engine/network/drivers/bridge/"},
		Remediation: Remediation{Text: "Attach the container to a user-defined network shared only with the services it needs.", DockerRun: "add --network <network>"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Workload == nil {
				return nil
			}
			mode := t.Workload.Namespaces["network"]
			// Docker treats a blank mode as the default bridge. Compose gives a
			// service without one its own project network.
			blankIsDefault := mode == "" && t.Source != snapshot.SourceCompose
			if mode == "default" || mode == "bridge" || blankIsDefault {
				return []Finding{fail(r, "Container is attached to the default bridge network.", map[string]any{"network_mode": orDefault(mode, "default")})}
			}
			return []Finding{pass(r, "Container does not use the default bridge network.")}
		},
	})

	registerRule(Rule{
		ID: "AMMIT-NET-006", Name: "management_port_published", Title: "Management or data port published",
		Area: "NET", Severity: SeverityMedium,
		Description: "Checks for ports commonly used by administrative and data services published beyond loopback.",
		Rationale:   "Databases, remote shells and control APIs are frequent targets and are rarely meant to face untrusted networks.",
		References:  []string{"https://docs.docker.com/engine/network/port-publishing/"},
		Remediation: Remediation{Text: "Keep the port on an internal network, or bind it to loopback.", DockerRun: "use -p 127.0.0.1:<host>:<container>"},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			var out []Finding
			for _, port := range w.Ports {
				service, known := managementPorts[portKey(port.Container)]
				if !known || port.Host == "" || loopback(port.HostIP) {
					continue
				}
				out = append(out, fail(r, fmt.Sprintf("Port %s, commonly used by %s, is published beyond loopback.", port.Container, service),
					map[string]any{"container_port": port.Container, "host_ip": orAll(port.HostIP), "host_port": port.Host, "service": service}))
			}
			if len(out) == 0 {
				return []Finding{pass(r, "No recognised management or data port is published beyond loopback.")}
			}
			sortFindings(out)
			return out
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-RES-004", Name: "no_cpu_limit", Title: "No CPU limit",
		Area: "RES", Severity: SeverityLow,
		// Kubernetes is excluded: CPU limits there cause throttling and many
		// clusters deliberately rely on requests instead.
		Sources: []snapshot.SourceKind{
			snapshot.SourceDocker, snapshot.SourcePodman, snapshot.SourceCompose,
			snapshot.SourceContainerd, snapshot.SourceOCI,
		},
		Description: "Checks whether the container has a CPU limit.",
		Rationale:   "Without a limit, one busy or compromised container can starve its neighbours of CPU time.",
		References:  []string{"https://docs.docker.com/engine/containers/resource_constraints/#cpu"},
		Remediation: Remediation{Text: "Set a CPU limit based on measured workload needs.", DockerRun: "add --cpus <n>"},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			if w.Resources.NanoCPUs > 0 {
				return []Finding{pass(r, fmt.Sprintf("CPU is limited to %.2f cores.", float64(w.Resources.NanoCPUs)/1e9))}
			}
			return []Finding{fail(r, "No CPU limit is configured.", map[string]any{"nano_cpus": 0})}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-K8S-001", Name: "service_account_token_mounted", Title: "Service account token mounted",
		Area: "K8S", Severity: SeverityMedium, Sources: kubernetesOnly,
		Description: "Checks whether a Kubernetes API token is mounted into the container.",
		Rationale:   "A compromised container can use the token to call the Kubernetes API with the service account's permissions.",
		References:  []string{"https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"},
		Remediation: Remediation{Text: "Set automountServiceAccountToken: false unless the workload calls the Kubernetes API."},
		Evaluate: kubernetesRule(func(k *snapshot.KubernetesWorkload, r *Rule) []Finding {
			if k.ServiceAccountToken {
				return []Finding{fail(r, "A Kubernetes API token is available to the container.", map[string]any{"service_account_token": true})}
			}
			return []Finding{pass(r, "Token automounting is disabled for the Pod.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-K8S-002", Name: "host_users_enabled", Title: "Pod uses the host user namespace",
		Area: "K8S", Severity: SeverityLow, Sources: kubernetesOnly,
		Description: "Checks whether the Pod opts in to its own user namespace with hostUsers: false.",
		Rationale:   "In the host user namespace, UID 0 in the container is UID 0 on the node if isolation fails.",
		References:  []string{"https://kubernetes.io/docs/concepts/workloads/pods/user-namespaces/"},
		Remediation: Remediation{Text: "Set hostUsers: false where the nodes and workload support user namespaces."},
		Evaluate: kubernetesRule(func(k *snapshot.KubernetesWorkload, r *Rule) []Finding {
			if k.HostUsers {
				return []Finding{fail(r, "Pod runs in the host user namespace, which is the default.", map[string]any{"host_users": true})}
			}
			return []Finding{pass(r, "Pod has its own user namespace.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-K8S-003", Name: "seccomp_profile_not_set", Title: "Seccomp profile not set",
		Area: "K8S", Severity: SeverityMedium, Sources: kubernetesOnly,
		Description: "Checks that a Linux container sets a seccomp profile on the Pod or container. AMMIT-SECOPT-002 reports an explicit Unconfined profile.",
		Rationale:   "Without a declared profile, system call filtering depends on node configuration that the Pod cannot guarantee.",
		References:  []string{podSecurity},
		Remediation: Remediation{Text: "Set securityContext.seccompProfile.type to RuntimeDefault or Localhost."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Workload == nil || t.Workload.Kubernetes == nil {
				return nil
			}
			k := t.Workload.Kubernetes
			switch {
			case k.WindowsPod, t.Workload.Privileged, strings.EqualFold(k.SeccompProfile, "Unconfined"):
				// Not applicable, or already reported by PRIV-001 or SECOPT-002.
				return nil
			case k.SeccompProfile == "":
				return []Finding{fail(r, "Neither the Pod nor the container sets a seccomp profile.", map[string]any{"seccomp_profile": ""})}
			default:
				return []Finding{pass(r, "Uses seccomp profile type "+k.SeccompProfile+".")}
			}
		},
	})

	registerRule(Rule{
		ID: "AMMIT-K8S-004", Name: "shared_process_namespace", Title: "Pod shares one process namespace",
		Area: "K8S", Severity: SeverityLow, Sources: kubernetesOnly,
		Description: "Checks whether containers in the Pod share a process namespace.",
		Rationale:   "Containers can view and signal each other's processes, so compromising one weakens the others.",
		References:  []string{"https://kubernetes.io/docs/tasks/configure-pod-container/share-process-namespace/"},
		Remediation: Remediation{Text: "Remove shareProcessNamespace unless a sidecar needs process access."},
		Evaluate: kubernetesRule(func(k *snapshot.KubernetesWorkload, r *Rule) []Finding {
			if k.ShareProcessNamespace {
				return []Finding{fail(r, "Containers in the Pod share a process namespace.", map[string]any{"share_process_namespace": true})}
			}
			return []Finding{pass(r, "Containers have separate process namespaces.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-K8S-005", Name: "host_path_volume", Title: "HostPath volume mounted",
		Area: "K8S", Severity: SeverityMedium, Sources: kubernetesOnly,
		Description: "Checks for hostPath volumes at paths that AMMIT-MOUNT-001 does not already treat as sensitive.",
		Rationale:   "Any hostPath ties the Pod to node files, survives the Pod, and is forbidden by the Baseline Pod Security Standard.",
		References:  []string{podSecurity},
		Remediation: Remediation{Text: "Use a persistent, projected, or ephemeral volume instead of hostPath."},
		Evaluate: workloadRule(func(w *snapshot.Workload, r *Rule) []Finding {
			var out []Finding
			hostPaths := 0
			for _, mount := range w.Mounts {
				if mount.Type != "bind" {
					continue
				}
				hostPaths++
				if _, sensitive := matchSensitive(mount.Source); sensitive {
					continue
				}
				out = append(out, fail(r, "hostPath "+mount.Source+" is mounted at "+mount.Destination+".",
					map[string]any{"source": mount.Source, "destination": mount.Destination, "read_only": mount.ReadOnly}))
			}
			if hostPaths == 0 {
				return []Finding{pass(r, "No hostPath volume is mounted.")}
			}
			sortFindings(out)
			return out
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-K8S-006", Name: "windows_host_process", Title: "Windows HostProcess container",
		Area: "K8S", Severity: SeverityCritical, Sources: kubernetesOnly,
		Description: "Checks whether the container runs as a Windows HostProcess container.",
		Rationale:   "HostProcess containers run directly on the Windows node with host access, equivalent to privileged mode.",
		References:  []string{podSecurity},
		Remediation: Remediation{Text: "Remove windowsOptions.hostProcess unless the workload administers the node."},
		Evaluate: kubernetesRule(func(k *snapshot.KubernetesWorkload, r *Rule) []Finding {
			if k.HostProcess {
				return []Finding{fail(r, "Container runs as a Windows HostProcess container.", map[string]any{"host_process": true})}
			}
			return []Finding{pass(r, "Not a HostProcess container.")}
		}),
	})

	registerRule(Rule{
		ID: "AMMIT-HOST-009", Name: "daemon_api_unprotected", Title: "Docker API exposed without client authentication",
		Area: "HOST", Severity: SeverityCritical,
		Description: "Checks daemon warnings for a TCP API listener without TLS or without client certificate verification.",
		Rationale:   "Anyone who can reach an unauthenticated Docker API has the equivalent of root on the host.",
		References:  []string{"https://docs.docker.com/engine/security/protect-access/"},
		Remediation: Remediation{Text: "Remove the TCP listener, use SSH, or require mutual TLS with --tlsverify."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection != nil || t.Info == nil {
				return nil
			}
			var out []Finding
			for _, exposure := range []struct{ marker, detail, kind string }{
				{"API is accessible on http://", "Docker API listens on TCP without encryption or authentication.", "no_tls"},
				{"without TLS client verification", "Docker API listens on TCP without verifying client certificates.", "no_client_verification"},
			} {
				for _, warning := range t.Info.Warnings {
					if strings.Contains(warning, exposure.marker) {
						out = append(out, fail(r, exposure.detail, map[string]any{"exposure": exposure.kind}))
						break
					}
				}
			}
			if len(out) == 0 {
				return []Finding{pass(r, "Daemon reports no unauthenticated TCP API listener.")}
			}
			return out
		},
	})
}

func workloadRule(evaluate func(*snapshot.Workload, *Rule) []Finding) func(*Target, *Rule) []Finding {
	return func(t *Target, r *Rule) []Finding {
		if t == nil || t.Workload == nil {
			return nil
		}
		return evaluate(t.Workload, r)
	}
}

func kubernetesRule(evaluate func(*snapshot.KubernetesWorkload, *Rule) []Finding) func(*Target, *Rule) []Finding {
	return func(t *Target, r *Rule) []Finding {
		if t == nil || t.Workload == nil || t.Workload.Kubernetes == nil {
			return nil
		}
		return evaluate(t.Workload.Kubernetes, r)
	}
}

// broadDeviceRule reports whether a rule such as "c *:* rwm" or "a" lets the
// container read or write every device of a type. Creating nodes alone (m) is
// allowed by default runtimes.
func broadDeviceRule(rule string) bool {
	fields := strings.Fields(rule)
	if len(fields) == 0 {
		return false
	}
	if len(fields) == 1 {
		return fields[0] == "a"
	}
	access := "rwm"
	if len(fields) > 2 {
		access = fields[2]
	}
	return (fields[0] == "a" || strings.HasPrefix(fields[1], "*")) && strings.ContainsAny(access, "rw")
}

func portKey(port string) string {
	port = strings.ToLower(strings.TrimSpace(port))
	if !strings.Contains(port, "/") {
		port += "/tcp"
	}
	return port
}

func loopback(ip string) bool {
	return ip == "::1" || ip == "localhost" || strings.HasPrefix(ip, "127.")
}

// AppliesTo reports whether the rule is meaningful for a source.
func (r Rule) AppliesTo(source snapshot.SourceKind) bool {
	if len(r.Sources) == 0 {
		return true
	}
	if source == "" {
		source = snapshot.SourceDocker
	}
	for _, candidate := range r.Sources {
		if candidate == source {
			return true
		}
	}
	return false
}

// SourceNames lists the sources a rule applies to, or nil for all of them.
func (r Rule) SourceNames() []string {
	out := make([]string, 0, len(r.Sources))
	for _, source := range r.Sources {
		out = append(out, string(source))
	}
	sort.Strings(out)
	return out
}
