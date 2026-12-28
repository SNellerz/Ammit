package source

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/secrets"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

type ComposeCollector struct {
	AmmitVersion string
	Ruleset      string
	Command      string
	Timeout      time.Duration
}

type composeModel struct {
	Name     string                    `json:"name"`
	Services map[string]composeService `json:"services"`
}

type composeService struct {
	Image           string             `json:"image"`
	User            string             `json:"user"`
	Privileged      bool               `json:"privileged"`
	ReadOnly        bool               `json:"read_only"`
	CapAdd          []string           `json:"cap_add"`
	CapDrop         []string           `json:"cap_drop"`
	SecurityOpt     []string           `json:"security_opt"`
	NetworkMode     string             `json:"network_mode"`
	Pid             string             `json:"pid"`
	Ipc             string             `json:"ipc"`
	UTS             string             `json:"uts"`
	UserNSMode      string             `json:"userns_mode"`
	Devices         []any              `json:"devices"`
	Volumes         []composeVolume    `json:"volumes"`
	Environment     map[string]*string `json:"environment"`
	Ports           []composePort      `json:"ports"`
	Networks        any                `json:"networks"`
	Restart         string             `json:"restart"`
	Deploy          composeDeploy      `json:"deploy"`
	Expose          []any              `json:"expose"`
	ExtraHosts      json.RawMessage    `json:"extra_hosts"`
	Logging         composeLogging     `json:"logging"`
	Runtime         string             `json:"runtime"`
	PublishAllPorts bool               `json:"publish_all_ports"`
	Sysctls         any                `json:"sysctls"`
	VolumesFrom     []string           `json:"volumes_from"`
	MemoryLimit     string             `json:"mem_limit"`
	PIDsLimit       *int64             `json:"pids_limit"`
	CPUs            json.RawMessage    `json:"cpus"`
	CPUQuota        int64              `json:"cpu_quota"`
	CPUPeriod       int64              `json:"cpu_period"`
	Cgroup          string             `json:"cgroup"`
	DeviceCgroup    []string           `json:"device_cgroup_rules"`
	GroupAdd        []string           `json:"group_add"`
	Command         []string           `json:"command"`
	Entrypoint      []string           `json:"entrypoint"`
	OOMScoreAdjust  int64              `json:"oom_score_adj"`
	UseAPISocket    bool               `json:"use_api_socket"`
	PreStart        []composeHook      `json:"pre_start"`
	PostStart       []composeHook      `json:"post_start"`
	PreStop         []composeHook      `json:"pre_stop"`
}

type composeHook struct {
	Privileged bool `json:"privileged"`
}

type composeVolume struct {
	Type     string `json:"type"`
	Source   string `json:"source"`
	Target   string `json:"target"`
	ReadOnly bool   `json:"read_only"`
	Bind     struct {
		Propagation string `json:"propagation"`
	} `json:"bind,omitempty"`
	Volume struct {
		NoCopy bool `json:"nocopy,omitempty"`
	} `json:"volume,omitempty"`
}

type composePort struct {
	Target    uint32 `json:"target"`
	Published string `json:"published"`
	Protocol  string `json:"protocol"`
	HostIP    string `json:"host_ip"`
}

type composeDeploy struct {
	Resources struct {
		Limits composeResources `json:"limits"`
	} `json:"resources"`
}

type composeResources struct {
	Memory    string          `json:"memory"`
	CPUs      json.RawMessage `json:"cpus"`
	PIDsLimit int64           `json:"pids"`
}

type composeLogging struct {
	Driver string `json:"driver"`
}

func (c *ComposeCollector) Kind() snapshot.SourceKind { return snapshot.SourceCompose }

func (c *ComposeCollector) Resolve(ctx context.Context, target string, opts ResolveOptions) ([]snapshot.TargetRef, error) {
	path, selector, err := parseComposeTarget(target, opts.Selector)
	if err != nil {
		return nil, err
	}
	model, err := c.config(ctx, path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(model.Services))
	for name := range model.Services {
		if selector == "" || name == selector {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if selector != "" && len(names) == 0 {
		return nil, fmt.Errorf("Compose service %q was not found", selector)
	}
	if len(names) == 0 {
		return nil, errors.New("Compose model contains no services")
	}
	targets := make([]snapshot.TargetRef, 0, len(names))
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		targets = append(targets, snapshot.TargetRef{
			Kind: snapshot.SourceCompose,
			URI:  "compose://" + filepath.ToSlash(absolute) + "#" + name,
			Name: name, Context: model.Name,
		})
	}
	return targets, nil
}

func (c *ComposeCollector) Collect(ctx context.Context, target snapshot.TargetRef) (snapshot.Snapshot, error) {
	path, _, err := parseComposeURI(target.URI)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	model, err := c.config(ctx, path)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	service, ok := model.Services[target.Name]
	if !ok {
		return snapshot.Snapshot{}, fmt.Errorf("Compose service %q was not found", target.Name)
	}
	return c.snapshot(target, model.Name, service, time.Now().UTC()), nil
}

func (c *ComposeCollector) config(ctx context.Context, path string) (composeModel, error) {
	command := strings.TrimSpace(c.Command)
	if command == "" {
		command = "docker"
	}
	args := []string{"compose", "-f", path, "config", "--format", "json"}
	lookup, err := exec.LookPath(command)
	if err != nil {
		return composeModel{}, fmt.Errorf("%s Compose CLI is unavailable: %w", command, err)
	}
	output, detail, err := runCommand(ctx, c.Timeout, lookup, args...)
	if err != nil {
		if detail != "" {
			return composeModel{}, fmt.Errorf("render Compose config: %s", detail)
		}
		return composeModel{}, fmt.Errorf("render Compose config: %w", err)
	}
	var model composeModel
	decoder := json.NewDecoder(bytes.NewReader(output))
	if err := decoder.Decode(&model); err != nil {
		return composeModel{}, fmt.Errorf("decode Compose config: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); err == nil {
		return composeModel{}, errors.New("decode Compose config: multiple JSON values")
	}
	if model.Services == nil {
		return composeModel{}, errors.New("Compose config has no services")
	}
	return model, nil
}

func (c *ComposeCollector) snapshot(target snapshot.TargetRef, project string, service composeService, collectedAt time.Time) snapshot.Snapshot {
	env := normalizeComposeEnvironment(service.Environment)
	mounts := normalizeComposeVolumes(service.Volumes)
	if service.UseAPISocket {
		// Compose adds this bind mount when it creates the container.
		mounts = append(mounts, snapshot.Mount{
			Type: "bind", Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock", Mode: volumeMode(false),
		})
	}
	hooks := composePrivilegedHooks(service)
	ports := normalizeComposePorts(service.Ports)
	devices := normalizeComposeDevices(service.Devices)
	extraHosts := normalizeComposeExtraHosts(service.ExtraHosts)
	namespaces := map[string]string{}
	if service.NetworkMode != "" {
		namespaces["network"] = service.NetworkMode
	}
	if service.Pid != "" {
		namespaces["pid"] = service.Pid
	}
	if service.Ipc != "" {
		namespaces["ipc"] = service.Ipc
	}
	if service.UTS != "" {
		namespaces["uts"] = service.UTS
	}
	if service.UserNSMode != "" {
		namespaces["user"] = service.UserNSMode
	}
	if service.Cgroup != "" {
		namespaces["cgroup"] = service.Cgroup
	}
	for _, rule := range service.DeviceCgroup {
		devices = append(devices, snapshot.Device{CgroupRule: rule})
	}
	sysctls := composeStringMap(service.Sysctls)
	command := append(append([]string(nil), service.Entrypoint...), service.Command...)
	cpus := composeCPUs(service.CPUs)
	if cpus == 0 {
		cpus = composeCPUs(service.Deploy.Resources.Limits.CPUs)
	}
	cpus = cpuLimit(cpus, service.CPUQuota, service.CPUPeriod)
	group := ""
	if service.User != "" {
		group = primaryGroup(service.User)
	}
	pids := service.Deploy.Resources.Limits.PIDsLimit
	if service.PIDsLimit != nil {
		pids = *service.PIDsLimit
	}
	var pidLimit *int64
	if pids > 0 {
		pidLimit = &pids
	}
	memoryLimit := service.Deploy.Resources.Limits.Memory
	if service.MemoryLimit != "" {
		memoryLimit = service.MemoryLimit
	}
	workload := &snapshot.Workload{
		Identity: project + "/" + target.Name, ImageRef: service.Image, Runtime: service.Runtime,
		State: "declared", User: service.User, Privileged: service.Privileged,
		ReadonlyRootFS: service.ReadOnly, CapabilitiesAdd: append([]string(nil), service.CapAdd...),
		CapabilitiesDrop: append([]string(nil), service.CapDrop...), SecurityOptions: append([]string(nil), service.SecurityOpt...),
		Namespaces: namespaces, Mounts: mounts, Devices: devices, Ports: ports,
		ExtraHosts: extraHosts, Environment: env,
		Resources: snapshot.ResourceLimits{
			MemoryBytes:    parseComposeBytes(memoryLimit),
			NanoCPUs:       cpus,
			PIDs:           pidLimit,
			OOMScoreAdjust: service.OOMScoreAdjust,
		},
		LogDriver: service.Logging.Driver, Sysctls: sysctls, PublishAllPorts: service.PublishAllPorts,
		AppArmorProfile: appArmorProfile(service.SecurityOpt),
		Command:         secrets.MaskArgs(command), CommandCredential: secrets.HasCredentialArgs(command),
		PrimaryGroup: group, SupplementalGroups: append([]string(nil), service.GroupAdd...),
		PrivilegedHooks: hooks,
	}
	observations := []snapshot.Observation{
		composeObserved("workload.identity", workload.Identity),
		composeObserved("workload.image_ref", service.Image),
		composeUserObservation(service.User),
		composeObserved("workload.environment", len(env)),
		composeObserved("workload.privileged", service.Privileged),
		composeObserved("workload.readonly_rootfs", service.ReadOnly),
		composeObserved("workload.capabilities", map[string][]string{"add": service.CapAdd, "drop": service.CapDrop}),
		composeObserved("workload.security_options", service.SecurityOpt),
		composeObserved("workload.namespaces", namespaces),
		composeObserved("workload.mounts", len(mounts)),
		composeObserved("workload.devices", len(devices)),
		composeObserved("workload.ports", len(ports)),
		composeObserved("workload.resources", workload.Resources),
		composePIDsObservation(pidLimit),
		composeMemoryObservation(memoryLimit),
		composeUnavailable("workload.resources.oom_kill", "Compose config does not expose runtime OOM policy"),
		composeObserved("workload.publish_all_ports", service.PublishAllPorts),
		composeObserved("workload.extra_hosts", len(extraHosts)),
		composeObserved("workload.log_driver", service.Logging.Driver),
		composeObserved("workload.sysctls", len(sysctls)),
		composeObserved("workload.device_cgroup_rules", len(service.DeviceCgroup)),
		composeObserved("workload.resources.cpu", cpus),
		composeObserved("workload.resources.oom_score", service.OOMScoreAdjust),
		composeObserved("workload.lifecycle_hooks", len(service.PreStart)+len(service.PostStart)+len(service.PreStop)),
		composeCommandObservation(service.Entrypoint, service.Command),
		groupObservation(service.User, group, service.GroupAdd, "docker compose config --format json"),
		composeUnsupported("host.api_exposure"),
		composeObserved("workload.apparmor_profile", appArmorProfile(service.SecurityOpt)),
		composeUnavailable("workload.masked_paths", "Compose config does not expose runtime masked paths"),
		composeUnavailable("workload.readonly_paths", "Compose config does not expose runtime read-only paths"),
		composeObserved("workload.runtime", service.Runtime),
		composeInferred("workload.state"),
		composeUnsupported("image.id"),
		composeUnsupported("image.reference"),
		composeUnsupported("image.created"),
		composeUnsupported("image.user"),
		composeUnsupported("host.runtime"),
		composeUnsupported("host.security_options"),
		composeUnsupported("host.cgroup"),
		composeUnsupported("host.userns_remap"),
		composeUnsupported("host.live_restore"),
		composeUnsupported("host.experimental"),
		composeUnsupported("host.insecure_registries"),
		composeUnsupported("host.swarm_state"),
	}
	image := &snapshot.Image{Reference: service.Image}
	return snapshot.Snapshot{
		Target: target, Workload: workload, Image: image, Observations: observations,
		Coverage: snapshot.BuildCoverage(observations),
		Provenance: snapshot.Provenance{
			Source: snapshot.SourceCompose, CollectedAt: collectedAt,
			Collector: "compose-config-json", AmmitVersion: c.AmmitVersion, RulesetVersion: c.Ruleset,
		},
	}
}

// composePrivilegedHooks returns names such as "post_start[0]".
func composePrivilegedHooks(service composeService) []string {
	var out []string
	for _, stage := range []struct {
		name  string
		hooks []composeHook
	}{
		{"pre_start", service.PreStart}, {"post_start", service.PostStart}, {"pre_stop", service.PreStop},
	} {
		for index, hook := range stage.hooks {
			if hook.Privileged {
				out = append(out, fmt.Sprintf("%s[%d]", stage.name, index))
			}
		}
	}
	return out
}

func parseComposeTarget(target, selector string) (string, string, error) {
	target = strings.TrimSpace(target)
	if strings.HasPrefix(target, "compose://") {
		path, parsedSelector, err := parseComposeURI(target)
		if err != nil {
			return "", "", err
		}
		if selector != "" && parsedSelector != "" && selector != parsedSelector {
			return "", "", errors.New("conflicting Compose service selectors")
		}
		if selector == "" {
			selector = parsedSelector
		}
		target = path
	}
	if target == "" {
		return "", "", errors.New("Compose file path is required")
	}
	return target, strings.TrimSpace(selector), nil
}

func parseComposeURI(uri string) (string, string, error) {
	raw := strings.TrimPrefix(uri, "compose://")
	path, selector, hasSelector := strings.Cut(raw, "#")
	path = strings.TrimSpace(path)
	if path == "" {
		return "", "", errors.New("Compose URI path is required")
	}
	if hasSelector {
		selector = strings.TrimSpace(selector)
	}
	return path, selector, nil
}

func normalizeComposeEnvironment(values map[string]*string) []snapshot.EnvironmentValue {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]snapshot.EnvironmentValue, 0, len(keys))
	for _, key := range keys {
		value := ""
		if values[key] != nil {
			value = *values[key]
		}
		out = append(out, environmentValue(key, value))
	}
	return out
}

func normalizeComposeVolumes(values []composeVolume) []snapshot.Mount {
	out := make([]snapshot.Mount, 0, len(values))
	for _, value := range values {
		out = append(out, snapshot.Mount{
			Type: value.Type, Source: value.Source, Destination: value.Target,
			Mode: volumeMode(value.ReadOnly), ReadOnly: value.ReadOnly,
			Propagation: value.Bind.Propagation,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Destination < out[j].Destination
	})
	return out
}

func normalizeComposePorts(values []composePort) []snapshot.Port {
	out := make([]snapshot.Port, 0, len(values))
	for _, value := range values {
		protocol := value.Protocol
		if protocol == "" {
			protocol = "tcp"
		}
		out = append(out, snapshot.Port{
			Container: strconv.FormatUint(uint64(value.Target), 10) + "/" + protocol,
			HostIP:    value.HostIP, Host: value.Published,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Container < out[j].Container
	})
	return out
}

func normalizeComposeDevices(values []any) []snapshot.Device {
	out := make([]snapshot.Device, 0, len(values))
	for _, raw := range values {
		device := snapshot.Device{}
		switch value := raw.(type) {
		case string:
			parts := strings.Split(value, ":")
			device.HostPath = parts[0]
			if len(parts) > 1 {
				device.ContainerPath = parts[1]
			}
			if len(parts) > 2 {
				device.Permissions = parts[2]
			}
		case map[string]any:
			device.HostPath = composeAnyString(value["source"])
			device.ContainerPath = composeAnyString(value["target"])
			device.Permissions = composeAnyString(value["permissions"])
		default:
			continue
		}
		if device.HostPath == "" {
			continue
		}
		out = append(out, device)
	}
	return out
}

func normalizeComposeExtraHosts(raw json.RawMessage) []string {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		return append([]string(nil), list...)
	}
	var values map[string]any
	if err := json.Unmarshal(raw, &values); err == nil {
		out := make([]string, 0, len(values))
		for name, address := range values {
			out = append(out, name+"="+composeAnyString(address))
		}
		sort.Strings(out)
		return out
	}
	return nil
}

func composeAnyString(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case nil:
		return ""
	default:
		return fmt.Sprint(typed)
	}
}

func parseComposeBytes(value string) int64 {
	value = strings.TrimSpace(strings.ToUpper(value))
	multiplier := int64(1)
	switch {
	case strings.HasSuffix(value, "K"), strings.HasSuffix(value, "KB"):
		multiplier = 1 << 10
	case strings.HasSuffix(value, "M"), strings.HasSuffix(value, "MB"):
		multiplier = 1 << 20
	case strings.HasSuffix(value, "G"), strings.HasSuffix(value, "GB"):
		multiplier = 1 << 30
	}
	trimmed := strings.TrimRight(value, "KMGIB")
	number, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil {
		return 0
	}
	return number * multiplier
}

// composeCPUs reads a CPU count, which Compose renders as a number or a string.
func composeCPUs(raw json.RawMessage) int64 {
	number, err := strconv.ParseFloat(strings.Trim(strings.TrimSpace(string(raw)), `"`), 64)
	if err != nil || number <= 0 {
		return 0
	}
	return int64(number * 1e9)
}

func composeStringMap(value any) map[string]string {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]string, len(typed))
		for key, item := range typed {
			out[key] = composeAnyString(item)
		}
		return out
	case []any:
		out := make(map[string]string, len(typed))
		for _, item := range typed {
			key, content, _ := strings.Cut(composeAnyString(item), "=")
			out[key] = content
		}
		return out
	default:
		return nil
	}
}

// composeCommandObservation reports what the service declares. Whichever half
// is not declared comes from the image, which is not inspected.
func composeCommandObservation(entrypoint, command []string) snapshot.Observation {
	switch {
	case entrypoint != nil && command != nil:
		return composeObserved("workload.command", len(entrypoint)+len(command))
	case entrypoint != nil || command != nil:
		return snapshot.Observation{
			Field: "workload.command", State: snapshot.ObservationInferred,
			Value: len(entrypoint) + len(command), Source: "docker compose config --format json",
			Confidence: snapshot.ConfidenceMedium, Detail: "the image may supply the rest of the command line",
		}
	default:
		return composeUnavailable("workload.command", "the command line is inherited from the uninspected image")
	}
}

func volumeMode(readOnly bool) string {
	if readOnly {
		return "ro"
	}
	return "rw"
}

func appArmorProfile(options []string) string {
	for _, option := range options {
		lower := strings.ToLower(option)
		if strings.HasPrefix(lower, "apparmor=") {
			return strings.TrimPrefix(option, "apparmor=")
		}
	}
	return ""
}

func composeObserved(field string, value any) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationObserved, Value: value,
		Source: "docker compose config --format json", Confidence: snapshot.ConfidenceDefinitive,
	}
}

func composeInferred(field string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationInferred,
		Value: "declared", Source: "docker compose config --format json",
		Confidence: snapshot.ConfidenceMedium, Detail: "service is declared but no live container was inspected",
	}
}

func composeUnsupported(field string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationNotRequested, Confidence: snapshot.ConfidenceMedium,
		Source: "docker compose config --format json", Detail: "live runtime or image inspection was not requested",
	}
}

func composeUnavailable(field, detail string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationUnsupported,
		Source: "docker compose config --format json", Confidence: snapshot.ConfidenceMedium,
		Detail: detail,
	}
}

func composeUserObservation(user string) snapshot.Observation {
	if strings.TrimSpace(user) == "" {
		return composeUnavailable("workload.user", "effective user is inherited from the uninspected image")
	}
	return composeObserved("workload.user", user)
}

func composePIDsObservation(limit *int64) snapshot.Observation {
	if limit == nil {
		return composeUnavailable("workload.resources.pids", "Compose config does not declare a PID limit")
	}
	return composeObserved("workload.resources.pids", *limit)
}

func composeMemoryObservation(value string) snapshot.Observation {
	if strings.TrimSpace(value) == "" {
		return composeUnavailable("workload.resources.memory", "Compose config does not declare a memory limit")
	}
	return composeObserved("workload.resources.memory", parseComposeBytes(value))
}
