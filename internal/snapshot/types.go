// Package snapshot defines the source-neutral inputs used by container
// security analysis.
package snapshot

import (
	"strings"
	"time"
)

type SourceKind string

const (
	SourceDocker     SourceKind = "docker"
	SourcePodman     SourceKind = "podman"
	SourceOCI        SourceKind = "oci"
	SourceContainerd SourceKind = "containerd"
	SourceKubernetes SourceKind = "kubernetes"
	SourceCompose    SourceKind = "compose"
)

type TargetRef struct {
	Kind      SourceKind `json:"kind"`
	URI       string     `json:"uri"`
	Name      string     `json:"name"`
	Namespace string     `json:"namespace,omitempty"`
	Context   string     `json:"context,omitempty"`
	Selector  string     `json:"selector,omitempty"`
}

type Confidence string

const (
	ConfidenceDefinitive Confidence = "definitive"
	ConfidenceHigh       Confidence = "high"
	ConfidenceMedium     Confidence = "medium"
	ConfidenceLow        Confidence = "low"
)

type ObservationState string

const (
	ObservationObserved      ObservationState = "observed"
	ObservationInferred      ObservationState = "inferred"
	ObservationAbsent        ObservationState = "absent"
	ObservationUnsupported   ObservationState = "unsupported"
	ObservationError         ObservationState = "error"
	ObservationNotRequested  ObservationState = "not_requested"
	ObservationNotApplicable ObservationState = "not_applicable"
)

type Observation struct {
	Field      string           `json:"field"`
	State      ObservationState `json:"state" jsonschema:"enum=observed|inferred|absent|unsupported|error|not_requested|not_applicable"`
	Value      any              `json:"value,omitempty"`
	Source     string           `json:"source,omitempty"`
	Confidence Confidence       `json:"confidence" jsonschema:"enum=definitive|high|medium|low"`
	Detail     string           `json:"detail,omitempty"`
}

type Workload struct {
	Identity         string             `json:"identity"`
	ImageRef         string             `json:"image_ref,omitempty"`
	ImageID          string             `json:"image_id,omitempty"`
	Runtime          string             `json:"runtime,omitempty"`
	State            string             `json:"state,omitempty"`
	User             string             `json:"user,omitempty"`
	Privileged       bool               `json:"privileged"`
	ReadonlyRootFS   bool               `json:"readonly_rootfs"`
	CapabilitiesAdd  []string           `json:"capabilities_add,omitempty"`
	CapabilitiesDrop []string           `json:"capabilities_drop,omitempty"`
	SecurityOptions  []string           `json:"security_options,omitempty"`
	AppArmorProfile  string             `json:"apparmor_profile,omitempty"`
	Namespaces       map[string]string  `json:"namespaces,omitempty"`
	Mounts           []Mount            `json:"mounts,omitempty"`
	MaskedPaths      []string           `json:"masked_paths,omitempty"`
	ReadonlyPaths    []string           `json:"readonly_paths,omitempty"`
	Devices          []Device           `json:"devices,omitempty"`
	Ports            []Port             `json:"ports,omitempty"`
	ExtraHosts       []string           `json:"extra_hosts,omitempty"`
	PublishAllPorts  bool               `json:"publish_all_ports"`
	LogDriver        string             `json:"log_driver,omitempty"`
	Sysctls          map[string]string  `json:"sysctls,omitempty"`
	OOMKillDisable   *bool              `json:"oom_kill_disable,omitempty"`
	Environment      []EnvironmentValue `json:"environment,omitempty"`
	Resources        ResourceLimits     `json:"resources,omitempty"`
	// Command is the container command line with credentials masked.
	Command []string `json:"command,omitempty"`
	// CommandCredential records that Command held a literal credential.
	CommandCredential  bool     `json:"command_credential,omitempty"`
	PrimaryGroup       string   `json:"primary_group,omitempty"`
	SupplementalGroups []string `json:"supplemental_groups,omitempty"`
	// PrivilegedHooks names the lifecycle hooks that run privileged.
	PrivilegedHooks []string            `json:"privileged_hooks,omitempty"`
	Kubernetes      *KubernetesWorkload `json:"kubernetes,omitempty"`
}

// KubernetesWorkload holds Pod settings that have no equivalent in the other
// sources.
type KubernetesWorkload struct {
	ServiceAccountToken    bool     `json:"service_account_token"`
	HostUsers              bool     `json:"host_users"`
	HostProcess            bool     `json:"host_process"`
	ShareProcessNamespace  bool     `json:"share_process_namespace"`
	SeccompProfile         string   `json:"seccomp_profile,omitempty"`
	WindowsPod             bool     `json:"windows_pod,omitempty"`
	SecretEnvironment      []string `json:"secret_environment,omitempty"`
	Namespace              string   `json:"namespace,omitempty"`
	PrivilegedSiblings     []string `json:"privileged_siblings,omitempty"`
	ControlPlaneToleration bool     `json:"control_plane_toleration"`
}

type Mount struct {
	Type        string `json:"type"`
	Source      string `json:"source,omitempty"`
	Destination string `json:"destination"`
	Mode        string `json:"mode,omitempty"`
	ReadOnly    bool   `json:"read_only"`
	Propagation string `json:"propagation,omitempty"`
}

type Device struct {
	HostPath      string `json:"host_path"`
	ContainerPath string `json:"container_path,omitempty"`
	Permissions   string `json:"permissions,omitempty"`
	CgroupRule    string `json:"cgroup_rule,omitempty"`
}

type Port struct {
	Container string `json:"container,omitempty"`
	HostIP    string `json:"host_ip,omitempty"`
	Host      string `json:"host,omitempty"`
}

type EnvironmentValue struct {
	Key       string `json:"key"`
	Value     string `json:"value"`
	Masked    bool   `json:"masked"`
	Sensitive bool   `json:"sensitive"`
	// Credential records that Value held a literal credential before masking.
	Credential bool `json:"credential,omitempty"`
}

type ResourceLimits struct {
	MemoryBytes    int64  `json:"memory_bytes,omitempty"`
	NanoCPUs       int64  `json:"nano_cpus,omitempty"`
	PIDs           *int64 `json:"pids,omitempty"`
	OOMScoreAdjust int64  `json:"oom_score_adjust,omitempty"`
}

type Host struct {
	Runtime            string            `json:"runtime,omitempty"`
	ServerVersion      string            `json:"server_version,omitempty"`
	OperatingSystem    string            `json:"operating_system,omitempty"`
	KernelVersion      string            `json:"kernel_version,omitempty"`
	CgroupVersion      string            `json:"cgroup_version,omitempty"`
	CgroupDriver       string            `json:"cgroup_driver,omitempty"`
	DefaultRuntime     string            `json:"default_runtime,omitempty"`
	SecurityOptions    []string          `json:"security_options,omitempty"`
	LiveRestoreEnabled bool              `json:"live_restore_enabled"`
	UserNSRemap        bool              `json:"userns_remap"`
	Rootless           bool              `json:"rootless"`
	Experimental       bool              `json:"experimental"`
	Runtimes           map[string]string `json:"runtimes,omitempty"`
}

type Image struct {
	ID           string            `json:"id,omitempty"`
	Reference    string            `json:"reference,omitempty"`
	RepoTags     []string          `json:"repo_tags,omitempty"`
	RepoDigests  []string          `json:"repo_digests,omitempty"`
	Created      string            `json:"created,omitempty"`
	Architecture string            `json:"architecture,omitempty"`
	OS           string            `json:"os,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
	User         string            `json:"user,omitempty"`
	Environment  []string          `json:"environment,omitempty"`
}

type Provenance struct {
	Source         SourceKind `json:"source"`
	CollectedAt    time.Time  `json:"collected_at"`
	Collector      string     `json:"collector"`
	APIVersion     string     `json:"api_version,omitempty"`
	AmmitVersion   string     `json:"ammit_version,omitempty"`
	RulesetVersion string     `json:"ruleset_version,omitempty"`
}

type Snapshot struct {
	Target       TargetRef     `json:"target"`
	Workload     *Workload     `json:"workload,omitempty"`
	Host         *Host         `json:"host,omitempty"`
	Image        *Image        `json:"image,omitempty"`
	Observations []Observation `json:"observations"`
	Coverage     Coverage      `json:"coverage"`
	Provenance   Provenance    `json:"provenance"`
}

func (s Snapshot) Confidence() Confidence {
	return lowerSnapshotConfidence(s.Coverage.Confidence)
}

func lowerSnapshotConfidence(value Confidence) Confidence {
	if value == "" {
		return ConfidenceLow
	}
	return value
}

// PrivilegedGroup reports whether membership grants root-group or engine access.
func PrivilegedGroup(group string) bool {
	switch strings.ToLower(strings.TrimSpace(group)) {
	case "0", "root", "docker":
		return true
	default:
		return false
	}
}
