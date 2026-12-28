package scan

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/secrets"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

func init() {
	registerRule(Rule{
		ID: "AMMIT-NS-005", Name: "host_user_namespace", Title: "Host user namespace",
		Area: "NS", Severity: SeverityHigh,
		Description: "Checks whether the container bypasses daemon user namespace remapping.",
		Rationale:   "Host user namespace mode maps container UID 0 to host UID 0, defeating user namespace isolation.",
		References:  []string{"https://docs.docker.com/engine/security/userns-remap/"},
		Remediation: Remediation{Text: "Use a private user namespace and do not override it with host mode.", DockerRun: "remove --userns=host"},
		Evaluate:    exactModeRule(func(t *Target) string { return t.Inspection.HostConfig.UsernsMode }, "host", "Uses the host user namespace."),
	})
	registerRule(Rule{
		ID: "AMMIT-NS-006", Name: "host_cgroup_namespace", Title: "Host cgroup namespace",
		Area: "NS", Severity: SeverityMedium,
		Description: "Checks whether the container shares the host cgroup namespace.",
		Rationale:   "A host cgroup namespace reveals host cgroup structure and weakens workload isolation.",
		References:  []string{"https://docs.docker.com/engine/containers/run/#cgroup-namespace"},
		Remediation: Remediation{Text: "Use a private cgroup namespace.", DockerRun: "add --cgroupns=private"},
		Evaluate:    exactModeRule(func(t *Target) string { return t.Inspection.HostConfig.CgroupnsMode }, "host", "Uses the host cgroup namespace."),
	})
	registerRule(Rule{
		ID: "AMMIT-NS-007", Name: "joined_container_namespace", Title: "Container namespace joined",
		Area: "NS", Severity: SeverityLow,
		Description: "Checks whether PID, network, or IPC namespaces are joined to another container or service.",
		Rationale:   "Joining another container's namespaces couples workloads and lets a compromise observe or signal the peer container.",
		References:  []string{"https://docs.docker.com/reference/cli/docker/container/run/#pid"},
		Remediation: Remediation{Text: "Give the workload its own PID, network, and IPC namespaces.", DockerRun: "remove --pid, --network, and --ipc options that name a container"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			var out []Finding
			for _, item := range []struct{ name, value string }{
				{"pid", t.Inspection.HostConfig.PidMode},
				{"network", t.Inspection.HostConfig.NetworkMode},
				{"ipc", t.Inspection.HostConfig.IpcMode},
			} {
				kind, peer, joined := strings.Cut(item.value, ":")
				if joined && (kind == "container" || kind == "service") {
					out = append(out, fail(r, "Shares the "+item.name+" namespace with another container.", map[string]any{
						"namespace": item.name, "mode": item.value, "container": peer,
					}))
				}
			}
			return out
		},
	})

	registerRule(Rule{
		ID: "AMMIT-FS-002", Name: "runtime_paths_unprotected", Title: "Runtime system paths unprotected",
		Area: "FS", Severity: SeverityHigh,
		Description: "Checks that non-privileged containers retain Docker's masked and read-only system paths.",
		Rationale:   "Empty masked or read-only path lists expose sensitive /proc and /sys kernel controls.",
		References:  []string{"https://docs.docker.com/engine/containers/run/#security-configuration"},
		Remediation: Remediation{Text: "Restore the runtime's default masked and read-only paths or use a compatible OCI runtime.", DockerRun: "remove --security-opt systempaths=unconfined"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil || t.Inspection.HostConfig.Privileged {
				return nil
			}
			masked := t.Inspection.HostConfig.MaskedPaths
			readonly := t.Inspection.HostConfig.ReadonlyPaths
			if masked == nil {
				masked = t.Inspection.MaskedPaths
			}
			if readonly == nil {
				readonly = t.Inspection.ReadonlyPaths
			}
			if len(masked) > 0 && len(readonly) > 0 {
				return []Finding{pass(r, "Default runtime masked and read-only paths are present.")}
			}
			return []Finding{fail(r, "Runtime masked or read-only system paths are empty.", map[string]any{
				"masked_paths": masked, "readonly_paths": readonly,
			})}
		},
	})
	registerRule(Rule{
		ID: "AMMIT-MOUNT-010", Name: "shared_mount_propagation", Title: "Shared mount propagation",
		Area: "MOUNT", Severity: SeverityHigh,
		Description: "Checks bind mounts for shared or rshared mount propagation.",
		Rationale:   "Shared mount propagation allows mount events to cross the container boundary and can expose host paths.",
		References:  []string{"https://docs.docker.com/engine/storage/bind-mounts/#configure-bind-propagation"},
		Remediation: Remediation{Text: "Use rprivate or a non-propagating mount where possible.", DockerRun: "set bind-propagation=rprivate"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			var out []Finding
			for _, mount := range t.Inspection.Mounts {
				prop := strings.ToLower(mount.Propagation)
				if prop == "shared" || prop == "rshared" {
					out = append(out, fail(r, mount.Source+" uses "+prop+" mount propagation.", map[string]any{
						"source": mount.Source, "destination": mount.Destination, "propagation": prop,
					}))
				}
			}
			sortFindings(out)
			return out
		},
	})

	registerRule(Rule{
		ID: "AMMIT-RES-001", Name: "no_pid_limit", Title: "No PID limit",
		Area: "RES", Severity: SeverityMedium,
		Description: "Checks whether the container can create an unbounded number of processes.",
		Rationale:   "Unlimited processes allow a compromised or faulty workload to exhaust host PID capacity.",
		References:  []string{"CIS Docker Benchmark 1.7, 5.29"},
		Remediation: Remediation{Text: "Set a PID limit appropriate for the workload.", DockerRun: "add --pids-limit <n>"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			if t.Inspection.HostConfig.PidsLimit != nil && *t.Inspection.HostConfig.PidsLimit > 0 {
				return []Finding{pass(r, fmt.Sprintf("PID count is limited to %d.", *t.Inspection.HostConfig.PidsLimit))}
			}
			var pidsLimit any
			if t.Inspection.HostConfig.PidsLimit != nil {
				pidsLimit = *t.Inspection.HostConfig.PidsLimit
			}
			return []Finding{fail(r, "No positive PID limit is configured.", map[string]any{"pids_limit": pidsLimit})}
		},
	})
	registerRule(Rule{
		ID: "AMMIT-RES-002", Name: "oom_kill_disabled", Title: "OOM killing disabled",
		Area: "RES", Severity: SeverityMedium,
		Description: "Checks whether the runtime is prevented from killing an out-of-memory container.",
		Rationale:   "Disabling OOM killing can leave the host or neighbouring workloads resource-starved.",
		References:  []string{"https://docs.docker.com/engine/containers/runmetrics/#oom-kill-disable"},
		Remediation: Remediation{Text: "Allow the kernel to terminate an out-of-memory process.", DockerRun: "remove --oom-kill-disable"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil || t.Inspection.HostConfig.OomKillDisable == nil || !*t.Inspection.HostConfig.OomKillDisable {
				return nil
			}
			return []Finding{fail(r, "OOM-kill-disable is enabled.", map[string]any{"oom_kill_disable": true})}
		},
	})
	registerRule(Rule{
		ID: "AMMIT-RES-003", Name: "no_memory_limit", Title: "No memory limit",
		Area: "RES", Severity: SeverityLow,
		Description: "Checks whether the container has a finite memory limit.",
		Rationale:   "An unlimited container can consume host memory and trigger broader service degradation.",
		References:  []string{"CIS Docker Benchmark 1.7, 5.11"},
		Remediation: Remediation{Text: "Set a memory limit based on measured workload needs.", DockerRun: "add --memory <size>"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			if t.Inspection.HostConfig.Memory > 0 {
				return []Finding{pass(r, fmt.Sprintf("Memory is limited to %d bytes.", t.Inspection.HostConfig.Memory))}
			}
			return []Finding{fail(r, "No memory limit is configured.", map[string]any{"memory_limit": t.Inspection.HostConfig.Memory})}
		},
	})

	registerRule(Rule{
		ID: "AMMIT-SECOPT-006", Name: "sysctls_configured", Title: "Container sysctls configured",
		Area: "SECOPT", Severity: SeverityMedium,
		Description: "Checks for explicit kernel parameter overrides on the container.",
		Rationale:   "Sysctl overrides can relax namespaced kernel controls and require security review.",
		References:  []string{"https://docs.docker.com/reference/cli/docker/container/run/#sysctl"},
		Remediation: Remediation{Text: "Remove unnecessary sysctl overrides and retain the namespaced defaults.", DockerRun: "remove --sysctl <key=value>"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			keys := make([]string, 0, len(t.Inspection.HostConfig.Sysctls))
			for key := range t.Inspection.HostConfig.Sysctls {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			var out []Finding
			for _, key := range keys {
				out = append(out, fail(r, "Container overrides sysctl "+key+".", map[string]any{"key": key, "value": t.Inspection.HostConfig.Sysctls[key]}))
			}
			return out
		},
	})
	registerRule(Rule{
		ID: "AMMIT-SECOPT-007", Name: "apparmor_profile_missing", Title: "AppArmor profile missing",
		Area: "SECOPT", Severity: SeverityMedium,
		Description: "Checks for a missing AppArmor profile when the daemon supports AppArmor.",
		Rationale:   "Without an AppArmor profile, the container lacks AppArmor mandatory access controls on an AppArmor-enabled host.",
		References:  []string{"https://docs.docker.com/engine/security/apparmor/"},
		Remediation: Remediation{Text: "Use Docker's default AppArmor profile or a workload-specific profile.", DockerRun: "remove settings that disable AppArmor"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil || t.Info == nil || !hasSecurityOption(t.Info, "apparmor") {
				return nil
			}
			if strings.TrimSpace(t.Inspection.AppArmorProfile) != "" {
				return []Finding{pass(r, "Uses AppArmor profile "+t.Inspection.AppArmorProfile+".")}
			}
			return []Finding{fail(r, "AppArmor is available on the host but no profile is active.", map[string]any{"apparmor_profile": ""})}
		},
	})
	registerRule(Rule{
		ID: "AMMIT-LOG-001", Name: "logs_disabled", Title: "Container logs disabled",
		Area: "LOG", Severity: SeverityLow,
		Description: "Checks for Docker's logging driver being explicitly disabled.",
		Rationale:   "Discarded logs remove audit trails and make incident response substantially harder.",
		References:  []string{"https://docs.docker.com/engine/logging/configure/"},
		Remediation: Remediation{Text: "Select a logging driver that stores or forwards container logs.", DockerRun: "replace --log-driver=none"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil || !strings.EqualFold(t.Inspection.HostConfig.LogConfig.Type, "none") {
				return nil
			}
			return []Finding{fail(r, "Container logging driver is none.", map[string]any{"log_driver": "none"})}
		},
	})
	registerRule(Rule{
		ID: "AMMIT-RT-001", Name: "runtime_isolation_profile", Title: "Container runtime selection",
		Area: "RT", Severity: SeverityInfo,
		Description: "Reports non-default runtimes and stronger sandbox runtimes available to the daemon.",
		Rationale:   "Alternative runtimes can materially strengthen or weaken isolation and should be visible to scanners.",
		References:  []string{"https://docs.docker.com/engine/daemon/alternative-container-runtimes/"},
		Remediation: Remediation{Text: "Review the selected runtime and prefer a sandboxing runtime where the workload permits."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil || t.Info == nil {
				return nil
			}
			runtime := t.Inspection.HostConfig.Runtime
			if runtime == "" {
				runtime = t.Info.DefaultRuntime
			}
			var out []Finding
			if runtime != "" && t.Info.DefaultRuntime != "" && runtime != t.Info.DefaultRuntime {
				out = append(out, info(r, "Container uses non-default runtime "+runtime+".", map[string]any{"runtime": runtime, "default_runtime": t.Info.DefaultRuntime}))
			}
			for name := range t.Info.Runtimes {
				lower := strings.ToLower(name)
				if (strings.Contains(lower, "gvisor") || strings.Contains(lower, "runsc") || strings.Contains(lower, "kata")) && runtime != name {
					out = append(out, info(r, "Sandbox runtime "+name+" is available but not selected.", map[string]any{"available_runtime": name, "runtime": runtime}))
				}
			}
			sortFindings(out)
			return out
		},
	})

	registerRule(Rule{
		ID: "AMMIT-ENV-001", Name: "secret_environment_variable", Title: "Secret-looking environment variable",
		Area: "ENV", Severity: SeverityHigh,
		Description: "Checks environment variable keys for names that commonly contain credentials or tokens.",
		Rationale:   "Secrets in container environment variables can be exposed through inspection APIs, process metadata, and crash reports.",
		References:  []string{"https://docs.docker.com/engine/swarm/secrets/"},
		Remediation: Remediation{Text: "Inject secrets at runtime using a secret store or mounted file rather than environment variables."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			keys := make([]string, 0)
			for _, value := range t.Inspection.Config.Env {
				key, _, _ := strings.Cut(value, "=")
				// NAME_FILE holds a path to a mounted secret, not the secret.
				if secrets.SensitiveKey(key) && !strings.HasSuffix(strings.ToUpper(key), "_FILE") {
					keys = append(keys, key)
				}
			}
			sort.Strings(keys)
			out := make([]Finding, 0, len(keys))
			for _, key := range keys {
				out = append(out, fail(r, "Environment variable "+key+" appears to contain a secret.", map[string]any{"key": key}))
			}
			return out
		},
	})

	registerRule(Rule{
		ID: "AMMIT-IMG-001", Name: "mutable_image_tag", Title: "Mutable or untagged image",
		Area: "IMG", Severity: SeverityMedium,
		Description: "Checks for latest or untagged container image references.",
		Rationale:   "Mutable references make deployments difficult to reproduce and may silently pull changed content.",
		References:  []string{"https://docs.docker.com/reference/cli/docker/image/tag/"},
		Remediation: Remediation{Text: "Use an explicit immutable version tag."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil || t.Inspection.Config.Image == "" {
				return nil
			}
			if t.Source == snapshot.SourceOCI && t.Image != nil && t.Image.ID != "" {
				return []Finding{pass(r, "OCI image is resolved by immutable manifest digest.")}
			}
			ref := t.Inspection.Config.Image
			if strings.Contains(ref, "@") {
				return nil
			}
			name, tag, tagged := imageTag(ref)
			if !tagged || strings.EqualFold(tag, "latest") {
				return []Finding{fail(r, "Image reference is not explicitly versioned.", map[string]any{"image": ref, "name": name, "tag": tag})}
			}
			return []Finding{pass(r, "Image uses explicit tag "+tag+".")}
		},
	})
	registerRule(Rule{
		ID: "AMMIT-IMG-002", Name: "image_not_digest_pinned", Title: "Image not digest-pinned",
		Area: "IMG", Severity: SeverityLow,
		Description: "Checks whether the container reference and image metadata identify a content digest.",
		Rationale:   "Digest pinning prevents an image tag from resolving to different content between deployments.",
		References:  []string{"https://docs.docker.com/reference/cli/docker/image/pull/#pull-an-image-by-digest"},
		Remediation: Remediation{Text: "Run an image reference pinned by sha256 digest."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			ref := t.Inspection.Config.Image
			if t.Source == snapshot.SourceOCI && t.Image != nil && t.Image.ID != "" {
				return []Finding{pass(r, "OCI image is identified by manifest digest.")}
			}
			hasRefDigest := strings.Contains(ref, "@sha256:")
			hasRepoDigest := t.Image != nil && len(t.Image.RepoDigests) > 0
			if hasRefDigest && hasRepoDigest {
				return []Finding{pass(r, "Image reference and metadata are digest-pinned.")}
			}
			return []Finding{fail(r, "Image is not pinned by a sha256 digest.", map[string]any{
				"image": ref, "reference_pinned": hasRefDigest, "repo_digests": lenRepoDigests(t.Image),
			})}
		},
	})
	registerRule(Rule{
		ID: "AMMIT-IMG-003", Name: "old_image", Title: "Old container image",
		Area: "IMG", Severity: SeverityLow,
		Description: "Checks image creation age against a configured maximum.",
		Rationale:   "Old images are more likely to miss security patches and rebuilt base layers.",
		References:  []string{"https://docs.docker.com/develop/security-best-practices/"},
		Remediation: Remediation{Text: "Rebuild and redeploy the image from maintained, patched base images."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Image == nil || t.Image.Created == "" {
				return nil
			}
			created, err := time.Parse(time.RFC3339Nano, t.Image.Created)
			if err != nil {
				f := findingBase(r)
				f.Status = StatusError
				f.Detail = "Unable to parse image creation timestamp."
				f.Evidence = map[string]any{"created": t.Image.Created}
				return []Finding{f}
			}
			age := t.Now.Sub(created)
			maxAge := t.ImageMaxAge
			evidence := map[string]any{"created": t.Image.Created, "age_days": int64(age.Hours() / 24), "max_age_days": int64(maxAge.Hours() / 24)}
			if age <= maxAge {
				return []Finding{pass(r, "Image age is within the configured limit.")}
			}
			return []Finding{fail(r, fmt.Sprintf("Image is %d days old (maximum %d).", int64(age.Hours()/24), int64(maxAge.Hours()/24)), evidence)}
		},
	})

	registerRule(Rule{
		ID: "AMMIT-NET-003", Name: "publish_all_ports", Title: "All exposed ports published",
		Area: "NET", Severity: SeverityLow,
		Description: "Checks whether Docker publishes every image-declared port.",
		Rationale:   "Publishing all ports can unintentionally expose internal or administrative services.",
		References:  []string{"CIS Docker Benchmark 1.7, 5.9"},
		Remediation: Remediation{Text: "Publish only required ports and bind them explicitly.", DockerRun: "remove --publish-all"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil || !t.Inspection.HostConfig.PublishAllPorts {
				return nil
			}
			return []Finding{fail(r, "PublishAllPorts is enabled.", map[string]any{"publish_all_ports": true})}
		},
	})
	registerRule(Rule{
		ID: "AMMIT-NET-004", Name: "host_gateway_mapping", Title: "Host gateway mapping",
		Area: "NET", Severity: SeverityInfo,
		Description: "Reports extra host mappings that resolve host-gateway.",
		Rationale:   "A host-gateway mapping makes the daemon host reachable from the container and should be explicitly reviewed.",
		References:  []string{"https://docs.docker.com/reference/cli/docker/container/run/#add-host"},
		Remediation: Remediation{Text: "Remove host-gateway mappings unless the workload explicitly requires daemon-host access."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			hosts := append([]string(nil), t.Inspection.HostConfig.ExtraHosts...)
			sort.Strings(hosts)
			var out []Finding
			for _, host := range hosts {
				if strings.Contains(strings.ToLower(host), "host-gateway") {
					out = append(out, info(r, "Extra host mapping grants host-gateway reachability: "+host+".", map[string]any{"mapping": host}))
				}
			}
			return out
		},
	})
	registerRule(Rule{
		ID: "AMMIT-CAP-004", Name: "net_raw_capability_added", Title: "NET_RAW capability added",
		Area: "CAP", Severity: SeverityMedium,
		Description: "Checks for explicit addition of CAP_NET_RAW.",
		Rationale:   "NET_RAW permits packet spoofing and raw network probing that can facilitate lateral movement.",
		References:  []string{"https://man7.org/linux/man-pages/man7/capabilities.7.html"},
		Remediation: Remediation{Text: "Remove NET_RAW unless raw packet access is strictly required.", DockerRun: "remove --cap-add NET_RAW"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			for _, capName := range t.Inspection.HostConfig.CapAdd {
				if strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(capName)), "CAP_") == "NET_RAW" {
					return []Finding{fail(r, "CAP_NET_RAW is explicitly added.", map[string]any{"capability": "NET_RAW"})}
				}
			}
			return nil
		},
	})

	registerHostRules()
}

func exactModeRule(value func(*Target) string, dangerous, detail string) func(*Target, *Rule) []Finding {
	return func(t *Target, r *Rule) []Finding {
		if t == nil || t.Inspection == nil {
			return nil
		}
		mode := value(t)
		if mode != dangerous {
			return nil
		}
		return []Finding{fail(r, detail, map[string]any{"namespace_mode": mode})}
	}
}

func registerHostRules() {
	registerRule(Rule{
		ID: "AMMIT-HOST-001", Name: "daemon_not_rootless", Title: "Daemon is not rootless",
		Area: "HOST", Severity: SeverityHigh,
		Description: "Checks whether the Docker daemon runs in rootless mode.",
		Rationale:   "Rootless mode limits daemon and container impact if an engine isolation flaw is exploited.",
		References:  []string{"CIS Docker Benchmark 1.7, 2.1", "https://docs.docker.com/engine/security/rootless/"},
		Remediation: Remediation{Text: "Run Docker Engine in rootless mode where operationally supported."},
		Evaluate: hostPostureRule(func(info *docker.Info) (bool, map[string]any) {
			return hasSecurityOption(info, "rootless"), map[string]any{"rootless": hasSecurityOption(info, "rootless")}
		}, "Daemon is not running in rootless mode."),
	})
	registerRule(Rule{
		ID: "AMMIT-HOST-002", Name: "userns_remap_disabled", Title: "User namespace remapping disabled",
		Area: "HOST", Severity: SeverityHigh,
		Description: "Checks daemon support for user namespace remapping.",
		Rationale:   "User namespace remapping maps container root to an unprivileged daemon-host UID.",
		References:  []string{"CIS Docker Benchmark 1.7, 2.9"},
		Remediation: Remediation{Text: "Enable daemon-wide userns-remap for containers that do not explicitly override it."},
		Evaluate: hostPostureRule(func(info *docker.Info) (bool, map[string]any) {
			enabled := hasSecurityOption(info, "userns")
			return enabled, map[string]any{"userns_remap": enabled}
		}, "Daemon user namespace remapping is not enabled."),
	})
	registerRule(Rule{
		ID: "AMMIT-HOST-003", Name: "live_restore_disabled", Title: "Live restore disabled",
		Area: "HOST", Severity: SeverityMedium,
		Description: "Checks whether daemon live restore is enabled.",
		Rationale:   "Live restore limits disruption during daemon upgrades or restarts.",
		References:  []string{"CIS Docker Benchmark 1.7, 2.15"},
		Remediation: Remediation{Text: "Enable live-restore in the daemon configuration when compatible with orchestration."},
		Evaluate: hostPostureRule(func(info *docker.Info) (bool, map[string]any) {
			return info.LiveRestoreEnabled, map[string]any{"live_restore": info.LiveRestoreEnabled}
		}, "Daemon live restore is disabled."),
	})
	registerRule(Rule{
		ID: "AMMIT-HOST-004", Name: "seccomp_default_unavailable", Title: "Default seccomp unavailable",
		Area: "HOST", Severity: SeverityHigh,
		Description: "Checks whether Docker reports a default seccomp profile.",
		Rationale:   "Docker's default seccomp profile blocks dangerous system calls unavailable to isolated applications.",
		References:  []string{"CIS Docker Benchmark 1.7, 5.22"},
		Remediation: Remediation{Text: "Run on a kernel with seccomp and enable Docker's default seccomp profile."},
		Evaluate: hostPostureRule(func(info *docker.Info) (bool, map[string]any) {
			return hasSecurityOption(info, "seccomp"), map[string]any{"seccomp": hasSecurityOption(info, "seccomp")}
		}, "Daemon does not report a seccomp security profile."),
	})
	registerRule(Rule{
		ID: "AMMIT-HOST-005", Name: "legacy_cgroup_version", Title: "Legacy cgroup version",
		Area: "HOST", Severity: SeverityMedium,
		Description: "Checks whether the daemon uses cgroup v2.",
		Rationale:   "Cgroup v2 provides a unified hierarchy and improved resource controls.",
		References:  []string{"https://docs.docker.com/config/containers/runmetrics/"},
		Remediation: Remediation{Text: "Enable cgroup v2 in the operating system and kernel configuration."},
		Evaluate: hostPostureRule(func(info *docker.Info) (bool, map[string]any) {
			return strings.EqualFold(strings.TrimSpace(info.CgroupVersion), "2"), map[string]any{"cgroup_version": info.CgroupVersion}
		}, "Daemon is not using cgroup v2."),
	})
	registerRule(Rule{
		ID: "AMMIT-HOST-006", Name: "experimental_daemon", Title: "Experimental daemon features",
		Area: "HOST", Severity: SeverityMedium,
		Description: "Checks for experimental Docker daemon features.",
		Rationale:   "Experimental features have a larger compatibility and security regression surface in production.",
		References:  []string{"CIS Docker Benchmark 1.7, 2.18"},
		Remediation: Remediation{Text: "Disable experimental features on production daemons."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection != nil || t.Info == nil || !t.Info.ExperimentalBuild {
				return nil
			}
			return []Finding{fail(r, "Daemon experimental features are enabled.", map[string]any{"experimental": true})}
		},
	})
	registerRule(Rule{
		ID: "AMMIT-HOST-007", Name: "insecure_registries", Title: "Insecure registries configured",
		Area: "HOST", Severity: SeverityMedium,
		Description: "Checks daemon registry configuration for insecure registry CIDRs.",
		Rationale:   "Insecure registries can permit unauthenticated image transport and malicious image substitution.",
		References:  []string{"CIS Docker Benchmark 1.7, 2.5"},
		Remediation: Remediation{Text: "Remove insecure registries and use registries with verified TLS certificates."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection != nil || t.Info == nil || len(t.Info.RegistryConfig.InsecureRegistryCIDRs) == 0 {
				return nil
			}
			cidrs := append([]string(nil), t.Info.RegistryConfig.InsecureRegistryCIDRs...)
			sort.Strings(cidrs)
			return []Finding{fail(r, "Daemon allows insecure registry addresses.", map[string]any{"insecure_registry_cidrs": cidrs})}
		},
	})
	registerRule(Rule{
		ID: "AMMIT-HOST-008", Name: "swarm_active", Title: "Swarm mode active",
		Area: "HOST", Severity: SeverityLow,
		Description: "Reports when daemon Swarm mode is active.",
		Rationale:   "Swarm managers expand daemon privileges and attack surface; activation should be intentional.",
		References:  []string{"CIS Docker Benchmark 1.7, 5.1"},
		Remediation: Remediation{Text: "Leave Swarm mode if orchestration is not required and the node is not a manager."},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection != nil || t.Info == nil || t.Info.Swarm.LocalNodeState != "active" {
				return nil
			}
			return []Finding{fail(r, "Docker Swarm mode is active.", map[string]any{"swarm_state": t.Info.Swarm.LocalNodeState, "control_available": t.Info.Swarm.ControlAvailable})}
		},
	})
}

func hostPostureRule(posture func(*docker.Info) (bool, map[string]any), detail string) func(*Target, *Rule) []Finding {
	return func(t *Target, r *Rule) []Finding {
		if t == nil || t.Inspection != nil || t.Info == nil {
			return nil
		}
		ok, evidence := posture(t.Info)
		if ok {
			return []Finding{pass(r, "Host posture is configured securely.")}
		}
		return []Finding{fail(r, detail, evidence)}
	}
}

func hasSecurityOption(info *docker.Info, name string) bool {
	name = strings.ToLower(name)
	for _, option := range info.SecurityOptions {
		lower := strings.ToLower(option)
		parts := strings.Split(lower, ",")
		if strings.Contains(parts[0], "name="+name) || parts[0] == name {
			return true
		}
	}
	return false
}

func imageTag(ref string) (name, tag string, tagged bool) {
	lastSlash := strings.LastIndex(ref, "/")
	lastColon := strings.LastIndex(ref, ":")
	if lastColon <= lastSlash {
		return ref, "", false
	}
	return ref[:lastColon], ref[lastColon+1:], true
}

func lenRepoDigests(image *docker.ImageInspection) int {
	if image == nil {
		return 0
	}
	return len(image.RepoDigests)
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].ID == findings[j].ID {
			return findings[i].Detail < findings[j].Detail
		}
		return findings[i].ID < findings[j].ID
	})
}
