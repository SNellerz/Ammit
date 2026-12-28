package scan

import (
	"fmt"
	"sort"

	"github.com/SNellerz/Ammit/internal/docker"
)

func init() {
	registerRule(Rule{
		ID: "AMMIT-NET-001", Name: "host_network_namespace", Title: "Host network namespace",
		Area: "NET", Severity: SeverityMedium,
		Description: "Checks whether the container shares the host network namespace.",
		Rationale:   "Host networking removes network isolation and lets a container bind host interfaces directly.",
		References:  []string{"CIS Docker Benchmark 1.7, 5.10"},
		Remediation: Remediation{Text: "Use a private Docker network instead of host networking.", DockerRun: "remove --network host"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil || t.Inspection.HostConfig.NetworkMode != "host" {
				return nil
			}
			return []Finding{fail(r, "Uses host networking; there is no network isolation from the host.", map[string]any{"network_mode": "host"})}
		},
	})

	registerRule(Rule{
		ID: "AMMIT-NET-002", Name: "port_all_interfaces", Title: "Port exposed on all interfaces",
		Area: "NET", Severity: SeverityLow,
		Description: "Checks published ports bound to every host interface.",
		Rationale:   "Binding a port to all interfaces may expose a service to untrusted networks unintentionally.",
		References:  []string{"https://docs.docker.com/engine/network/port-publishing/"},
		Remediation: Remediation{Text: "Bind published ports to a loopback or explicitly trusted host address when public access is not required.", DockerRun: "use -p 127.0.0.1:<host>:<container>"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			ports := make([]string, 0, len(t.Inspection.HostConfig.PortBindings))
			for port := range t.Inspection.HostConfig.PortBindings {
				ports = append(ports, port)
			}
			sort.Strings(ports)
			var out []Finding
			for _, port := range ports {
				bindings := append([]docker.PortBinding(nil), t.Inspection.HostConfig.PortBindings[port]...)
				sort.Slice(bindings, func(i, j int) bool {
					if bindings[i].HostIP == bindings[j].HostIP {
						return bindings[i].HostPort < bindings[j].HostPort
					}
					return bindings[i].HostIP < bindings[j].HostIP
				})
				for _, binding := range bindings {
					if binding.HostIP != "" && binding.HostIP != "0.0.0.0" && binding.HostIP != "::" {
						continue
					}
					hostIP := orAll(binding.HostIP)
					out = append(out, fail(r,
						fmt.Sprintf("%s is published on %s:%s; bind to 127.0.0.1 if it need not be public.", port, hostIP, binding.HostPort),
						map[string]any{"container_port": port, "host_ip": hostIP, "host_port": binding.HostPort}))
				}
			}
			return out
		},
	})
}
