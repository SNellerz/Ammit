// Package standards provides reviewable control mappings used by rules and
// generated machine interfaces.
package standards

import (
	"fmt"
	"sort"
	"strings"
)

type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

type Mapping struct {
	Standard   string     `json:"standard"`
	Version    string     `json:"version,omitempty"`
	Control    string     `json:"control"`
	Profile    string     `json:"profile,omitempty"`
	Confidence Confidence `json:"confidence" jsonschema:"enum=high|medium|low"`
	Note       string     `json:"note,omitempty"`
}

func ForRule(id string) []Mapping {
	mapping := func(standard, version, control, note string) Mapping {
		return Mapping{
			Standard: standard, Version: version, Control: control,
			Confidence: ConfidenceMedium, Note: note,
		}
	}
	switch id {
	case "AMMIT-PRIV-001":
		return []Mapping{
			mapping("CIS Docker Benchmark", "1.7", "5.4", "Privileged container execution."),
			mapping("NSA/CISA Kubernetes Hardening Guidance", "1.2", "Non-privileged containers", "Kubernetes privileged mode should be disabled."),
		}
	case "AMMIT-USER-001":
		return []Mapping{
			mapping("CIS Docker Benchmark", "1.7", "4.1", "Container image user should not be root."),
			mapping("NSA/CISA Kubernetes Hardening Guidance", "1.2", "runAsNonRoot", "Workloads should run as a non-root user."),
		}
	case "AMMIT-CAP-001", "AMMIT-CAP-002", "AMMIT-CAP-003", "AMMIT-CAP-004":
		return []Mapping{mapping("CIS Docker Benchmark", "1.7", "5.3", "Restrict Linux capabilities.")}
	case "AMMIT-MOUNT-001", "AMMIT-MOUNT-010":
		return []Mapping{mapping("CIS Docker Benchmark", "1.7", "5.5", "Restrict sensitive host bind mounts and propagation.")}
	case "AMMIT-DEV-001", "AMMIT-DEV-002", "AMMIT-DEV-003", "AMMIT-DEV-004":
		return []Mapping{mapping("CIS Docker Benchmark", "1.7", "5.6", "Restrict host device access.")}
	case "AMMIT-FS-001", "AMMIT-FS-002":
		return []Mapping{mapping("CIS Docker Benchmark", "1.7", "5.12", "Protect container filesystems and system paths.")}
	case "AMMIT-SECOPT-001", "AMMIT-SECOPT-002", "AMMIT-SECOPT-003", "AMMIT-SECOPT-004", "AMMIT-SECOPT-005":
		return []Mapping{mapping("CIS Docker Benchmark", "1.7", "5.2", "Retain kernel isolation and container security options.")}
	case "AMMIT-NET-001":
		return []Mapping{mapping("CIS Docker Benchmark", "1.7", "5.9", "Avoid host network namespace.")}
	case "AMMIT-NET-002", "AMMIT-NET-003":
		return []Mapping{mapping("CIS Docker Benchmark", "1.7", "5.13", "Restrict published ports and host exposure.")}
	case "AMMIT-RES-001", "AMMIT-RES-002", "AMMIT-RES-003":
		return []Mapping{mapping("CIS Docker Benchmark", "1.7", "5.10", "Configure workload resource limits.")}
	case "AMMIT-IMG-001", "AMMIT-IMG-002", "AMMIT-IMG-003":
		return []Mapping{
			mapping("SLSA Supply Chain", "1.0", "Build provenance and immutable inputs", "Use reproducible, identifiable image content."),
		}
	case "AMMIT-ENV-001":
		return []Mapping{
			mapping("OWASP Container Security Cheat Sheet", "current", "Secrets management", "Do not expose secrets through environment inspection."),
		}
	case "AMMIT-ENV-003":
		return []Mapping{mapping("OWASP Kubernetes Security Cheat Sheet", "current", "Secrets management", "Prefer mounted secrets to environment variables.")}
	case "AMMIT-K8S-001":
		return []Mapping{mapping("OWASP Kubernetes Security Cheat Sheet", "current", "Service account tokens", "Disable automounting when the workload does not call the API.")}
	case "AMMIT-K8S-003":
		return []Mapping{mapping("Kubernetes Pod Security Standards", "restricted", "Seccomp", "The profile must be set explicitly.")}
	case "AMMIT-K8S-005":
		return []Mapping{mapping("Kubernetes Pod Security Standards", "baseline", "HostPath Volumes", "HostPath volumes are forbidden.")}
	case "AMMIT-K8S-006":
		return []Mapping{mapping("Kubernetes Pod Security Standards", "baseline", "HostProcess", "Privileged access to the Windows node is disallowed.")}
	case "AMMIT-K8S-007":
		return []Mapping{mapping("Kubernetes Pod Security Standards", "baseline", "Privileged Containers", "The check covers every container in the Pod.")}
	default:
		return nil
	}
}

func Validate(mappings []Mapping) error {
	seen := map[string]bool{}
	for _, mapping := range mappings {
		if strings.TrimSpace(mapping.Standard) == "" || strings.TrimSpace(mapping.Control) == "" {
			return fmt.Errorf("standards mapping requires standard and control")
		}
		switch mapping.Confidence {
		case ConfidenceHigh, ConfidenceMedium, ConfidenceLow:
		default:
			return fmt.Errorf("invalid standards confidence %q", mapping.Confidence)
		}
		key := mapping.Standard + "\x00" + mapping.Version + "\x00" + mapping.Control
		if seen[key] {
			return fmt.Errorf("duplicate standards mapping %q", mapping.Control)
		}
		seen[key] = true
	}
	return nil
}

func Sorted(mappings []Mapping) []Mapping {
	out := append([]Mapping(nil), mappings...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Standard != out[j].Standard {
			return out[i].Standard < out[j].Standard
		}
		return out[i].Control < out[j].Control
	})
	return out
}
