package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/secrets"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

type ContainerdCollector struct {
	AmmitVersion string
	Ruleset      string
	Command      string
	Endpoint     string
	Timeout      time.Duration
}

type criContainers struct {
	Containers []criContainer `json:"containers"`
}

type criContainer struct {
	ID       string `json:"id"`
	PodID    string `json:"podSandboxId"`
	Metadata struct {
		Name    string `json:"name"`
		Attempt int    `json:"attempt"`
	} `json:"metadata"`
	Image struct {
		Image    string `json:"image"`
		Username string `json:"username,omitempty"`
	} `json:"image"`
	ImageRef string            `json:"imageRef"`
	State    string            `json:"state"`
	Labels   map[string]string `json:"labels"`
}

type criInspection struct {
	Status criContainer    `json:"status"`
	Info   json.RawMessage `json:"info"`
}

type criImages struct {
	Images []struct {
		ID          string   `json:"id"`
		RepoTags    []string `json:"repoTags"`
		RepoDigests []string `json:"repoDigests"`
		Size        uint64   `json:"size"`
		UID         *int64   `json:"uid,omitempty"`
		Username    string   `json:"username,omitempty"`
		Spec        struct {
			User string `json:"user,omitempty"`
		} `json:"spec,omitempty"`
	} `json:"images"`
}

type criInfo struct {
	Image       string `json:"image"`
	ImageID     string `json:"imageID"`
	Runtime     string `json:"runtimeType"`
	Sandbox     string `json:"sandboxID"`
	RuntimeSpec *struct {
		Process struct {
			User *struct {
				UID            *int64  `json:"uid"`
				GID            *int64  `json:"gid"`
				AdditionalGIDs []int64 `json:"additionalGids"`
			} `json:"user,omitempty"`
			Args         []string `json:"args"`
			Env          []string `json:"env"`
			Capabilities *struct {
				Bounding  []string `json:"bounding"`
				Effective []string `json:"effective"`
				Permitted []string `json:"permitted"`
				Ambient   []string `json:"ambient"`
			} `json:"capabilities,omitempty"`
		} `json:"process"`
		Root *struct {
			Readonly *bool `json:"readonly,omitempty"`
		} `json:"root,omitempty"`
		Linux struct {
			Namespaces []struct {
				Type string `json:"type"`
				Path string `json:"path"`
			} `json:"namespaces"`
			MaskedPaths   []string `json:"maskedPaths"`
			ReadonlyPaths []string `json:"readonlyPaths"`
			Resources     *struct {
				Devices []struct {
					Allow  bool   `json:"allow"`
					Type   string `json:"type"`
					Major  *int64 `json:"major"`
					Minor  *int64 `json:"minor"`
					Access string `json:"access"`
				} `json:"devices"`
			} `json:"resources"`
			Devices []struct {
				Path        string `json:"path"`
				Type        string `json:"type"`
				Major       int64  `json:"major"`
				Minor       int64  `json:"minor"`
				Permissions string `json:"fileMode"`
			} `json:"devices"`
		} `json:"linux"`
		Mounts []struct {
			Destination string   `json:"destination"`
			Type        string   `json:"type"`
			Source      string   `json:"source"`
			Options     []string `json:"options"`
		} `json:"mounts"`
	} `json:"runtimeSpec,omitempty"`
}

func (c *ContainerdCollector) Kind() snapshot.SourceKind { return snapshot.SourceContainerd }

func (c *ContainerdCollector) Resolve(ctx context.Context, target string, _ ResolveOptions) ([]snapshot.TargetRef, error) {
	target = strings.TrimPrefix(target, "containerd://")
	containers, err := c.list(ctx)
	if err != nil {
		return nil, err
	}
	target = strings.TrimSpace(target)
	matches := make([]snapshot.TargetRef, 0, 2)
	for _, container := range containers {
		name := container.Metadata.Name
		if container.ID == target || strings.HasPrefix(container.ID, target) || name == target {
			matches = append(matches, snapshot.TargetRef{
				Kind:    snapshot.SourceContainerd,
				URI:     "containerd://" + container.ID,
				Name:    name,
				Context: container.PodID,
			})
		}
	}
	switch len(matches) {
	case 0:
		return nil, fmt.Errorf("no CRI container matching %q", target)
	case 1:
		return matches, nil
	default:
		return nil, fmt.Errorf("CRI container reference %q is ambiguous", target)
	}
}

func (c *ContainerdCollector) List(ctx context.Context) ([]snapshot.TargetRef, error) {
	containers, err := c.list(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]snapshot.TargetRef, 0, len(containers))
	for _, container := range containers {
		name := container.Metadata.Name
		if name == "" {
			name = container.ID
		}
		out = append(out, snapshot.TargetRef{
			Kind: snapshot.SourceContainerd, URI: "containerd://" + container.ID,
			Name: name, Context: container.PodID,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name == out[j].Name {
			return out[i].URI < out[j].URI
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (c *ContainerdCollector) Collect(ctx context.Context, target snapshot.TargetRef) (snapshot.Snapshot, error) {
	id := strings.TrimPrefix(target.URI, "containerd://")
	inspection, err := c.inspect(ctx, id)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	status := inspection.Status
	if target.Name == "" {
		target.Name = status.Metadata.Name
	}
	var info criInfo
	if len(inspection.Info) > 0 && string(inspection.Info) != "null" {
		_ = json.Unmarshal(inspection.Info, &info)
		// Older crictl versions wrap info as a map of JSON-encoded values.
		if info.RuntimeSpec == nil {
			var wrapped map[string]json.RawMessage
			if err := json.Unmarshal(inspection.Info, &wrapped); err == nil {
				for _, value := range wrapped {
					var encoded string
					if json.Unmarshal(value, &encoded) == nil {
						var wrappedInfo criInfo
						if json.Unmarshal([]byte(encoded), &wrappedInfo) == nil && wrappedInfo.RuntimeSpec != nil {
							info = wrappedInfo
							break
						}
					}
				}
			}
		}
	}
	image := c.image(ctx, status.ImageRef)
	return c.snapshot(target, status, info, image, time.Now().UTC()), nil
}

func (c *ContainerdCollector) list(ctx context.Context) ([]criContainer, error) {
	output, err := c.run(ctx, "ps", "-a", "-o", "json")
	if err != nil {
		return nil, err
	}
	var payload criContainers
	if err := json.Unmarshal(output, &payload); err != nil {
		return nil, fmt.Errorf("decode crictl containers: %w", err)
	}
	return payload.Containers, nil
}

func (c *ContainerdCollector) inspect(ctx context.Context, id string) (criInspection, error) {
	output, err := c.run(ctx, "inspect", id, "-o", "json")
	if err != nil {
		return criInspection{}, err
	}
	var payload criInspection
	if err := json.Unmarshal(output, &payload); err != nil {
		return criInspection{}, fmt.Errorf("decode crictl inspection: %w", err)
	}
	return payload, nil
}

func (c *ContainerdCollector) image(ctx context.Context, imageRef string) *snapshot.Image {
	if imageRef == "" {
		return nil
	}
	output, err := c.run(ctx, "images", imageRef, "-o", "json")
	if err != nil {
		return nil
	}
	var payload criImages
	if err := json.Unmarshal(output, &payload); err != nil || len(payload.Images) == 0 {
		return nil
	}
	found := payload.Images[0]
	return &snapshot.Image{
		ID: found.ID, Reference: imageRef, RepoTags: found.RepoTags,
		RepoDigests: found.RepoDigests, User: found.Username,
	}
}

func (c *ContainerdCollector) run(ctx context.Context, args ...string) ([]byte, error) {
	command := strings.TrimSpace(c.Command)
	if command == "" {
		command = "crictl"
	}
	path, err := exec.LookPath(command)
	if err != nil {
		return nil, fmt.Errorf("crictl is unavailable: %w", err)
	}
	if endpoint := strings.TrimSpace(c.Endpoint); endpoint != "" {
		args = append([]string{"--runtime-endpoint", endpoint}, args...)
	}
	output, detail, err := runCommand(ctx, c.Timeout, path, args...)
	if err != nil {
		if detail != "" {
			return nil, fmt.Errorf("crictl %s: %s", args[0], detail)
		}
		return nil, fmt.Errorf("crictl %s: %w", args[0], err)
	}
	return output, nil
}

func (c *ContainerdCollector) snapshot(target snapshot.TargetRef, status criContainer, info criInfo, image *snapshot.Image, collectedAt time.Time) snapshot.Snapshot {
	infoAvailable := info.RuntimeSpec != nil
	spec := info.RuntimeSpec
	var env []snapshot.EnvironmentValue
	var mounts []snapshot.Mount
	var devices []snapshot.Device
	if infoAvailable {
		env = redactCRIEnvironment(spec.Process.Env)
		if spec.Mounts != nil {
			mounts = make([]snapshot.Mount, 0, len(spec.Mounts))
		}
		for _, mount := range spec.Mounts {
			readOnly := false
			for _, option := range mount.Options {
				if option == "ro" {
					readOnly = true
				}
			}
			mounts = append(mounts, snapshot.Mount{
				Type: mount.Type, Source: mount.Source, Destination: mount.Destination,
				Mode: strings.Join(mount.Options, ","), ReadOnly: readOnly,
			})
		}
		if spec.Linux.Devices != nil {
			devices = make([]snapshot.Device, 0, len(spec.Linux.Devices))
		}
		for _, device := range spec.Linux.Devices {
			devices = append(devices, snapshot.Device{
				HostPath: device.Path, ContainerPath: device.Path, Permissions: device.Permissions,
			})
		}
		if spec.Linux.Resources != nil {
			for _, rule := range spec.Linux.Resources.Devices {
				if rule.Allow {
					devices = append(devices, snapshot.Device{
						CgroupRule: criDeviceRule(rule.Type, rule.Major, rule.Minor, rule.Access),
					})
				}
			}
		}
	}
	var namespaces map[string]string
	observedNamespaces := map[string]bool{}
	if infoAvailable {
		namespaces = map[string]string{}
		for _, namespaceType := range []string{"pid", "network", "ipc", "uts", "user", "cgroup"} {
			namespaces[namespaceType] = "host"
		}
		for _, namespace := range spec.Linux.Namespaces {
			namespaces[namespace.Type] = namespace.Path
			observedNamespaces[namespace.Type] = true
		}
	}
	user := ""
	uidAvailable := infoAvailable && spec.Process.User != nil && spec.Process.User.UID != nil
	if uidAvailable {
		user = fmt.Sprintf("%d", *spec.Process.User.UID)
	}
	readonlyAvailable := infoAvailable && spec.Root != nil && spec.Root.Readonly != nil
	readonly := false
	if readonlyAvailable {
		readonly = *spec.Root.Readonly
	}
	capAdd, capDrop, capabilities := criCapabilities(info)
	workload := &snapshot.Workload{
		Identity: status.ID, ImageRef: status.Image.Image, ImageID: status.ImageRef,
		Runtime: info.Runtime, State: status.State, User: user,
		ReadonlyRootFS:   readonly,
		CapabilitiesAdd:  capAdd,
		CapabilitiesDrop: capDrop, Namespaces: namespaces, Mounts: mounts, Devices: devices,
		Environment: env,
	}
	if infoAvailable {
		workload.Command = secrets.MaskArgs(spec.Process.Args)
		workload.CommandCredential = secrets.HasCredentialArgs(spec.Process.Args)
		if spec.Process.User != nil && spec.Process.User.GID != nil {
			workload.PrimaryGroup = fmt.Sprintf("%d", *spec.Process.User.GID)
			workload.SupplementalGroups = groupIDs(spec.Process.User.AdditionalGIDs)
		}
	}
	observations := []snapshot.Observation{
		criObserved("workload.identity", status.ID),
		criObserved("workload.image_ref", status.Image.Image),
		criObserved("workload.state", status.State),
		criUnsupported("workload.ports"),
		criUnsupported("workload.publish_all_ports"),
		criUnsupported("workload.extra_hosts"),
		criUnsupported("workload.log_driver"),
		criUnsupported("workload.resources"),
		criUnsupported("workload.resources.pids"),
		criUnsupported("workload.resources.memory"),
		criUnsupported("workload.resources.cpu"),
		criUnsupported("workload.resources.oom_kill"),
		criUnsupported("workload.security_options"),
		criUnsupported("workload.apparmor_profile"),
		criUnsupported("workload.sysctls"),
		criUnsupported("workload.privileged"),
		criUnsupported("host.runtime"),
		criUnsupported("host.security_options"),
		criUnsupported("host.cgroup"),
		criUnsupported("host.userns_remap"),
		criUnsupported("host.live_restore"),
		criUnsupported("host.experimental"),
		criUnsupported("host.insecure_registries"),
		criUnsupported("host.swarm_state"),
		criUnsupported("host.api_exposure"),
	}
	if info.Runtime != "" {
		observations = append(observations, criObserved("workload.runtime", info.Runtime))
	} else {
		observations = append(observations, criUnsupported("workload.runtime"))
	}
	if !infoAvailable {
		observations = append(observations,
			criUnsupportedLow("workload.user"), criUnsupportedLow("workload.capabilities"),
			criUnsupportedLow("workload.readonly_rootfs"), criUnsupportedLow("workload.mounts"),
			criUnsupportedLow("workload.namespaces"), criUnsupportedLow("workload.devices"),
			criUnsupportedLow("workload.environment"), criUnsupportedLow("workload.masked_paths"),
			criUnsupportedLow("workload.readonly_paths"), criUnsupportedLow("workload.command"),
			criUnsupportedLow("workload.group"), criUnsupportedLow("workload.device_cgroup_rules"))
	} else {
		if uidAvailable {
			observations = append(observations, criObserved("workload.user", user))
		} else {
			observations = append(observations, criUnsupported("workload.user"))
		}
		observations = append(observations, capabilities)
		if spec.Process.Args != nil {
			observations = append(observations, criObserved("workload.command", len(spec.Process.Args)))
		} else {
			observations = append(observations, criUnsupported("workload.command"))
		}
		if workload.PrimaryGroup != "" {
			observations = append(observations, criObserved("workload.group", map[string]any{
				"primary": workload.PrimaryGroup, "supplemental": workload.SupplementalGroups,
			}))
		} else {
			observations = append(observations, criUnsupported("workload.group"))
		}
		if spec.Linux.Resources != nil && spec.Linux.Resources.Devices != nil {
			observations = append(observations, criObserved("workload.device_cgroup_rules", len(spec.Linux.Resources.Devices)))
		} else {
			observations = append(observations, criUnsupported("workload.device_cgroup_rules"))
		}
		if readonlyAvailable {
			observations = append(observations, criObserved("workload.readonly_rootfs", readonly))
		} else {
			observations = append(observations, criUnsupported("workload.readonly_rootfs"))
		}
		if spec.Mounts != nil {
			observations = append(observations, criObserved("workload.mounts", len(mounts)))
		} else {
			observations = append(observations, criUnsupported("workload.mounts"))
		}
		observations = append(observations,
			criObserved("workload.devices", len(devices)),
			criObserved("workload.environment", len(env)),
			criObserved("workload.masked_paths", len(spec.Linux.MaskedPaths)),
			criObserved("workload.readonly_paths", len(spec.Linux.ReadonlyPaths)))
		namespacesInferred := false
		for namespaceType := range namespaces {
			if !observedNamespaces[namespaceType] {
				namespacesInferred = true
				break
			}
		}
		if namespacesInferred {
			observations = append(observations, criInferred("workload.namespaces", namespaces,
				"OCI namespaces omitted from the runtime spec inherit the host namespaces"))
		} else {
			observations = append(observations, criObserved("workload.namespaces", namespaces))
		}
	}
	if image != nil {
		observations = append(observations,
			criObserved("image.id", image.ID), criObserved("image.reference", image.Reference),
			criObserved("image.user", image.User), criUnsupported("image.created"))
	} else {
		observations = append(observations,
			criUnsupported("image.id"), criUnsupported("image.reference"),
			criUnsupported("image.user"), criUnsupported("image.created"))
	}
	snap := snapshot.Snapshot{
		Target: target, Workload: workload, Image: image, Observations: observations,
		Coverage: snapshot.BuildCoverage(observations),
		Provenance: snapshot.Provenance{
			Source: snapshot.SourceContainerd, CollectedAt: collectedAt,
			Collector: "containerd-cri-crictl", AmmitVersion: c.AmmitVersion,
			RulesetVersion: c.Ruleset,
		},
	}
	if !infoAvailable {
		snap.Coverage.Confidence = snapshot.ConfidenceLow
	}
	return snap
}

// containerdDefaultCapabilities is the bounding set containerd gives a
// container that asks for no changes.
var containerdDefaultCapabilities = map[string]bool{
	"CAP_CHOWN": true, "CAP_DAC_OVERRIDE": true, "CAP_FSETID": true, "CAP_FOWNER": true,
	"CAP_MKNOD": true, "CAP_NET_RAW": true, "CAP_SETGID": true, "CAP_SETUID": true,
	"CAP_SETFCAP": true, "CAP_SETPCAP": true, "CAP_NET_BIND_SERVICE": true,
	"CAP_SYS_CHROOT": true, "CAP_KILL": true, "CAP_AUDIT_WRITE": true,
}

// criCapabilities compares the bounding set with the containerd default. Only
// capabilities beyond the default count as added. An empty set means that all
// were dropped; OCI encoders omit an empty bounding list, so a capabilities
// object without one is inferred to be empty.
func criCapabilities(info criInfo) (added, dropped []string, observation snapshot.Observation) {
	const field = "workload.capabilities"
	added, dropped = []string{}, []string{}
	if info.RuntimeSpec == nil || info.RuntimeSpec.Process.Capabilities == nil {
		return added, dropped, criUnsupported(field)
	}
	bounding := info.RuntimeSpec.Process.Capabilities.Bounding
	for _, capability := range bounding {
		if !containerdDefaultCapabilities[strings.ToUpper(capability)] {
			added = append(added, capability)
		}
	}
	sort.Strings(added)
	if len(bounding) == 0 {
		dropped = append(dropped, "ALL")
	}
	value := map[string][]string{"add": added, "drop": dropped}
	if bounding == nil {
		return added, dropped, criInferred(field, value, "the runtime spec lists no bounding capabilities")
	}
	return added, dropped, criObserved(field, value)
}

func criDeviceRule(kind string, major, minor *int64, access string) string {
	number := func(value *int64) string {
		if value == nil || *value < 0 {
			return "*"
		}
		return fmt.Sprintf("%d", *value)
	}
	if kind == "" {
		kind = "a"
	}
	return kind + " " + number(major) + ":" + number(minor) + " " + access
}

func redactCRIEnvironment(values []string) []snapshot.EnvironmentValue {
	out := make([]snapshot.EnvironmentValue, 0, len(values))
	for _, value := range values {
		key, content, _ := strings.Cut(value, "=")
		out = append(out, environmentValue(key, content))
	}
	return out
}

func criObserved(field string, value any) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationObserved, Value: value,
		Source: "crictl", Confidence: snapshot.ConfidenceDefinitive,
	}
}

func criUnsupported(field string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationNotRequested,
		Source: "crictl", Confidence: snapshot.ConfidenceMedium,
		Detail: "field is unavailable from the selected CRI response",
	}
}

func criUnsupportedLow(field string) snapshot.Observation {
	observation := criUnsupported(field)
	observation.Confidence = snapshot.ConfidenceLow
	return observation
}

func criInferred(field string, value any, detail string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationInferred, Value: value,
		Source: "crictl", Confidence: snapshot.ConfidenceMedium, Detail: detail,
	}
}

var ErrCRICLIUnavailable = errors.New("crictl is unavailable")
