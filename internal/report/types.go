package report

import (
	"github.com/SNellerz/Ammit/internal/attackpath"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
	"github.com/SNellerz/Ammit/internal/standards"
)

// Types in this package define the stable JSON data payloads emitted by ammit.

type JSONError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type Envelope struct {
	SchemaVersion string     `json:"schema_version"`
	GeneratedAt   string     `json:"generated_at" jsonschema:"description=UTC RFC3339 generation timestamp,format=date-time"`
	Tool          string     `json:"tool"`
	Version       string     `json:"version"`
	OK            bool       `json:"ok"`
	Command       string     `json:"command,omitempty"`
	Target        string     `json:"target,omitempty"`
	Output        string     `json:"output,omitempty"`
	Data          any        `json:"data,omitempty"`
	Error         *JSONError `json:"error,omitempty"`
}

type RuleCatalogEntry struct {
	ID          string                  `json:"id"`
	Name        string                  `json:"name"`
	Title       string                  `json:"title"`
	Area        string                  `json:"area"`
	Severity    scan.Severity           `json:"severity" jsonschema:"enum=CRITICAL|HIGH|MEDIUM|LOW|INFO"`
	Description string                  `json:"description"`
	Rationale   string                  `json:"rationale"`
	References  []string                `json:"references"`
	Remediation scan.Remediation        `json:"remediation"`
	Inputs      []scan.InputRequirement `json:"inputs"`
	Standards   []standards.Mapping     `json:"standards,omitempty"`
	Sources     []string                `json:"sources,omitempty"`
}

type RulesReport struct {
	Ruleset string             `json:"ruleset"`
	Rules   []RuleCatalogEntry `json:"rules"`
}

type StandardsReport struct {
	Standards []StandardsEntry `json:"standards"`
	Unmapped  []string         `json:"unmapped_rule_ids,omitempty"`
}

type StandardsEntry struct {
	RuleID   string              `json:"rule_id"`
	RuleName string              `json:"rule_name"`
	Mappings []standards.Mapping `json:"mappings"`
}

type ContainerRow struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Image  string `json:"image"`
	State  string `json:"state"`
	Status string `json:"status"`
	FullID string `json:"full_id"`
}

type LsReport struct {
	Containers []ContainerRow `json:"containers"`
}

type MountRow struct {
	Type        string `json:"type"`
	Source      string `json:"source"`
	Destination string `json:"destination"`
	Mode        string `json:"mode"`
	RW          bool   `json:"rw"`
}

type ConfigReport struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Image           string     `json:"image"`
	ImageID         string     `json:"image_id"`
	ImageDigest     string     `json:"image_digest"` // deprecated alias of image_id, kept for compatibility
	Created         string     `json:"created"`
	State           string     `json:"state"`
	Running         bool       `json:"running"`
	OOMKilled       bool       `json:"oom_killed"`
	Entrypoint      []string   `json:"entrypoint"`
	Cmd             []string   `json:"cmd"`
	WorkingDir      string     `json:"working_dir"`
	User            string     `json:"user"`
	RestartPolicy   string     `json:"restart_policy"`
	MemoryLimit     int64      `json:"memory_limit"`
	NanoCPUs        int64      `json:"nano_cpus"`
	Env             []string   `json:"env"`
	Mounts          []MountRow `json:"mounts"`
	CapAdd          []string   `json:"cap_add"`
	CapDrop         []string   `json:"cap_drop"`
	ReadonlyRootfs  bool       `json:"readonly_rootfs"`
	SecurityOptions []string   `json:"security_options"`
}

type NetEndpoint struct {
	IPAddress   string `json:"ip_address"`
	Gateway     string `json:"gateway"`
	MacAddress  string `json:"mac_address"`
	NetworkID   string `json:"network_id"`
	IPPrefixLen int    `json:"ip_prefix_len"`
}

type PortBindingRow struct {
	HostIP   string `json:"host_ip"`
	HostPort string `json:"host_port"`
}

type TrafficReport struct {
	RxBytes   uint64 `json:"rx_bytes"`
	TxBytes   uint64 `json:"tx_bytes"`
	RxErrors  uint64 `json:"rx_errors"`
	TxErrors  uint64 `json:"tx_errors"`
	RxDropped uint64 `json:"rx_dropped"`
	TxDropped uint64 `json:"tx_dropped"`
}

type NetReport struct {
	NetworkMode    string                      `json:"network_mode"`
	Networks       map[string]NetEndpoint      `json:"networks"`
	PortBindings   map[string][]PortBindingRow `json:"port_bindings"`
	TrafficPresent bool                        `json:"traffic_present"`
	Traffic        *TrafficReport              `json:"traffic,omitempty"`
}

type StatsMetrics struct {
	CPUPercent    float64 `json:"cpu_percent"`
	OnlineCPUs    uint32  `json:"online_cpus"`
	MemUsage      uint64  `json:"mem_usage"`
	MemLimit      uint64  `json:"mem_limit"`
	MemPercent    float64 `json:"mem_percent"`
	BlkReadBytes  uint64  `json:"blk_read_bytes"`
	BlkWriteBytes uint64  `json:"blk_write_bytes"`
	NetRxBytes    uint64  `json:"net_rx_bytes"`
	NetTxBytes    uint64  `json:"net_tx_bytes"`
	NetRxErrors   uint64  `json:"net_rx_errors"`
	NetTxErrors   uint64  `json:"net_tx_errors"`
	NetRxDropped  uint64  `json:"net_rx_dropped"`
	NetTxDropped  uint64  `json:"net_tx_dropped"`
}

type StatsReport struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
	Reason  string `json:"reason,omitempty"`
	// Inlined when non-nil; omitted entirely when the container is not running.
	*StatsMetrics
}

type RecommendationRow struct {
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
}

type RecommendReport struct {
	StatsPresent    bool                `json:"stats_present"`
	Recommendations []RecommendationRow `json:"recommendations"`
}

type FindingRow struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Severity    string            `json:"severity"` // deprecated PASS alias; use status.
	Status      scan.Status       `json:"status" jsonschema:"enum=fail|pass|info|suppressed|error|unknown"`
	Check       string            `json:"check"` // deprecated alias of title; kept through 1.0.
	Detail      string            `json:"detail"`
	Evidence    map[string]any    `json:"evidence,omitempty"`
	Remediation *scan.Remediation `json:"remediation,omitempty"`
	References  []string          `json:"references,omitempty"`
	Suppression *scan.Suppression `json:"suppression,omitempty"`
}

type ScanReport struct {
	Name           string         `json:"name,omitempty"`
	ContainerID    string         `json:"container_id,omitempty"`
	Image          string         `json:"image"`
	ImageID        string         `json:"image_id"`
	Ruleset        string         `json:"ruleset"`
	Verdict        scan.Verdict   `json:"verdict" jsonschema:"enum=WORTHY|WEIGHED|DEVOURED"`
	Provenance     ScanProvenance `json:"provenance"`
	Policy         *PolicyReport  `json:"policy,omitempty"`
	ConfigFindings []FindingRow   `json:"config_findings"`
	ConfigSummary  map[string]int `json:"config_summary"`
	CVEEnabled     bool           `json:"cve_enabled"`
	CVEStatus      string         `json:"cve_status,omitempty"` // "ok" | "trivy_not_found" | "scan_failed"
	CVEError       string         `json:"cve_error,omitempty"`
	// Pointers so that a clean scan still emits [] / {} rather than omitting the keys.
	CVEFindings *[]FindingRow   `json:"cve_findings,omitempty"`
	CVESummary  *map[string]int `json:"cve_summary,omitempty"`
}

type ScanProvenance struct {
	ContainerID    string `json:"container_id"`
	ImageID        string `json:"image_id"`
	ImageRef       string `json:"image_ref"`
	DaemonVersion  string `json:"daemon_version"`
	APIVersion     string `json:"api_version"`
	AmmitVersion   string `json:"ammit_version"`
	TrivyVersion   string `json:"trivy_version"`
	RulesetVersion string `json:"ruleset_version"`
	ScannedAt      string `json:"scanned_at"`
}

type AuditReport struct {
	Target      string              `json:"target"`
	Source      snapshot.SourceKind `json:"source"`
	Name        string              `json:"name,omitempty"`
	ContainerID string              `json:"container_id,omitempty"`
	Image       string              `json:"image"`
	ImageID     string              `json:"image_id"`
	Ruleset     string              `json:"ruleset"`
	Verdict     scan.Verdict        `json:"verdict" jsonschema:"enum=WORTHY|WEIGHED|DEVOURED"`
	Coverage    snapshot.Coverage   `json:"coverage"`
	Provenance  ScanProvenance      `json:"provenance"`
	Policy      *PolicyReport       `json:"policy,omitempty"`
	Findings    []FindingRow        `json:"findings"`
	// AllFindings is Findings before the display-only severity filter, so that
	// baselines do not mistake a hidden finding for a fixed one.
	AllFindings []FindingRow      `json:"-"`
	Summary     map[string]int    `json:"summary"`
	CVEStatus   string            `json:"cve_status,omitempty"`
	CVEError    string            `json:"cve_error,omitempty"`
	AttackPaths []attackpath.Path `json:"attack_paths,omitempty"`
	Diff        any               `json:"diff,omitempty"`
}

type AuditAllReport struct {
	Results  []AuditReport     `json:"results"`
	Summary  map[string]int    `json:"summary"`
	Verdict  scan.Verdict      `json:"verdict" jsonschema:"enum=WORTHY|WEIGHED|DEVOURED"`
	Coverage snapshot.Coverage `json:"coverage"`
	Policy   *PolicyReport     `json:"policy,omitempty"`
}

type CoverageReport struct {
	Target   string              `json:"target"`
	Source   snapshot.SourceKind `json:"source"`
	Coverage snapshot.Coverage   `json:"coverage"`
	Verdict  scan.Verdict        `json:"verdict"`
	Unknown  int                 `json:"unknown"`
}

type AIFinding struct {
	ID         string              `json:"id"`
	Severity   scan.Severity       `json:"severity" jsonschema:"enum=CRITICAL|HIGH|MEDIUM|LOW|INFO"`
	Status     scan.Status         `json:"status"`
	Why        string              `json:"why"`
	Evidence   map[string]any      `json:"evidence,omitempty"`
	Fix        string              `json:"fix,omitempty"`
	Confidence snapshot.Confidence `json:"confidence,omitempty"`
}

type AIReport struct {
	SchemaVersion string                 `json:"schema_version"`
	Tool          string                 `json:"tool"`
	Command       string                 `json:"command"`
	Target        string                 `json:"target"`
	Source        snapshot.SourceKind    `json:"source"`
	Verdict       scan.Verdict           `json:"verdict" jsonschema:"enum=WORTHY|WEIGHED|DEVOURED"`
	Coverage      snapshot.CoverageState `json:"coverage" jsonschema:"enum=complete|partial|unsupported|error|not_requested"`
	Confidence    snapshot.Confidence    `json:"confidence" jsonschema:"enum=definitive|high|medium|low"`
	Findings      []AIFinding            `json:"findings"`
	Unknowns      []snapshot.Observation `json:"unknowns,omitempty"`
	Policy        *PolicyReport          `json:"policy,omitempty"`
	NextActions   []AINextAction         `json:"next_actions,omitempty"`
	AttackPaths   []attackpath.Path      `json:"attack_paths,omitempty"`
}

type AttackPathReport struct {
	Target string              `json:"target"`
	Source snapshot.SourceKind `json:"source"`
	Graph  attackpath.Graph    `json:"graph"`
}

type AINextAction struct {
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments,omitempty"`
}

type AIAllReport struct {
	SchemaVersion string            `json:"schema_version"`
	Tool          string            `json:"tool"`
	Command       string            `json:"command"`
	Verdict       scan.Verdict      `json:"verdict" jsonschema:"enum=WORTHY|WEIGHED|DEVOURED"`
	Coverage      snapshot.Coverage `json:"coverage"`
	Summary       map[string]int    `json:"summary"`
	Results       []AIReport        `json:"results"`
	Policy        *PolicyReport     `json:"policy,omitempty"`
}

type PolicyReport struct {
	FailOn string `json:"fail_on"`
	Failed bool   `json:"failed"`
}

type ScanAllReport struct {
	Results []ScanReport   `json:"results"`
	Summary map[string]int `json:"summary"`
	Verdict scan.Verdict   `json:"verdict" jsonschema:"enum=WORTHY|WEIGHED|DEVOURED"`
	Policy  *PolicyReport  `json:"policy,omitempty"`
}

type HostReport struct {
	ServerVersion   string         `json:"server_version"`
	OperatingSystem string         `json:"operating_system"`
	KernelVersion   string         `json:"kernel_version"`
	CgroupVersion   string         `json:"cgroup_version"`
	CgroupDriver    string         `json:"cgroup_driver"`
	DefaultRuntime  string         `json:"default_runtime"`
	LiveRestore     bool           `json:"live_restore"`
	Rootless        bool           `json:"rootless"`
	Experimental    bool           `json:"experimental"`
	SecurityOptions []string       `json:"security_options"`
	Warnings        []string       `json:"warnings"`
	Ruleset         string         `json:"ruleset"`
	Verdict         scan.Verdict   `json:"verdict" jsonschema:"enum=WORTHY|WEIGHED|DEVOURED"`
	Findings        []FindingRow   `json:"findings"`
	Summary         map[string]int `json:"summary"`
	Policy          *PolicyReport  `json:"policy,omitempty"`
}

type AllReport struct {
	Config     ConfigReport    `json:"config"`
	Net        NetReport       `json:"net"`
	Stats      *StatsReport    `json:"stats,omitempty"`
	StatsError string          `json:"stats_error"`
	Recommend  RecommendReport `json:"recommend"`
	Scan       ScanReport      `json:"scan"`
}
