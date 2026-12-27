package source

import (
	"bytes"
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
	RuntimeSpec struct {
		Process struct {
			User struct {
				UID int64 `json:"uid"`
			} `json:"user"`
			Env          []string `json:"env"`
			Capabilities struct {
				Bounding  []string `json:"bounding"`
				Effective []string `json:"effective"`
				Permitted []string `json:"permitted"`
				Ambient   []string `json:"ambient"`
			} `json:"capabilities"`
		} `json:"process"`
		Linux struct {
			ReadonlyRootfs bool `json:"readonlyRootfs"`
			Namespaces     []struct {
				Type string `json:"type"`
				Path string `json:"path"`
			} `json:"namespaces"`
			MaskedPaths   []string `json:"maskedPaths"`
			ReadonlyPaths []string `json:"readonlyPaths"`
			Devices       []struct {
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
	} `json:"runtimeSpec"`
}

func (c *ContainerdCollector) Kind() snapshot.SourceKind { return snapshot.SourceContainerd }

func (c *ContainerdCollector) Resolve(ctx context.Context, target string, _ ResolveOptions) ([]snapshot.TargetRef, error) {
	if strings.HasPrefix(target, "containerd://") {
		target = strings.TrimPrefix(target, "containerd://")
	}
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
	infoAvailable := len(inspection.Info) > 0 && string(inspection.Info) != "null"
	if infoAvailable {
		if err := json.Unmarshal(inspection.Info, &info); err != nil {
			// Older crictl versions wrap info as a map of JSON-encoded values.
			var wrapped map[string]json.RawMessage
			if wrappedErr := json.Unmarshal(inspection.Info, &wrapped); wrappedErr == nil {
				for _, value := range wrapped {
					var encoded string
					if json.Unmarshal(value, &encoded) == nil {
						_ = json.Unmarshal([]byte(encoded), &info)
					}
				}
			}
		}
	}
	image := c.image(ctx, status.ImageRef)
	return c.snapshot(target, status, info, infoAvailable, image, time.Now().UTC()), nil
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
	cmd := exec.CommandContext(ctx, path, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	output, err := cmd.Output()
	if err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return nil, fmt.Errorf("crictl %s: %s", args[0], detail)
		}
		return nil, fmt.Errorf("crictl %s: %w", args[0], err)
	}
	return output, nil
}

func (c *ContainerdCollector) snapshot(target snapshot.TargetRef, status criContainer, info criInfo, infoAvailable bool, image *snapshot.Image, collectedAt time.Time) snapshot.Snapshot {
	env := redactCRIEnvironment(info.RuntimeSpec.Process.Env)
	mounts := make([]snapshot.Mount, 0, len(info.RuntimeSpec.Mounts))
	for _, mount := range info.RuntimeSpec.Mounts {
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
	devices := make([]snapshot.Device, 0, len(info.RuntimeSpec.Linux.Devices))
	for _, device := range info.RuntimeSpec.Linux.Devices {
		devices = append(devices, snapshot.Device{
			HostPath: device.Path, ContainerPath: device.Path, Permissions: device.Permissions,
		})
	}
	namespaces := map[string]string{}
	for _, namespace := range info.RuntimeSpec.Linux.Namespaces {
		namespaces[namespace.Type] = namespace.Path
	}
	user := ""
	if infoAvailable {
		user = fmt.Sprintf("%d", info.RuntimeSpec.Process.User.UID)
	}
	workload := &snapshot.Workload{
		Identity: status.ID, ImageRef: status.Image.Image, ImageID: status.ImageRef,
		Runtime: info.Runtime, State: status.State, User: user,
		ReadonlyRootFS:   info.RuntimeSpec.Linux.ReadonlyRootfs,
		CapabilitiesAdd:  append([]string(nil), info.RuntimeSpec.Process.Capabilities.Bounding...),
		CapabilitiesDrop: []string{}, Namespaces: namespaces, Mounts: mounts, Devices: devices,
		Environment: env,
	}
	observations := []snapshot.Observation{
		criObserved("workload.identity", status.ID),
		criObserved("workload.image_ref", status.Image.Image),
		criObserved("workload.state", status.State),
		criObserved("workload.runtime", info.Runtime),
		criObserved("workload.namespaces", namespaces),
		criUnsupported("workload.ports"),
		criUnsupported("workload.publish_all_ports"),
		criUnsupported("workload.extra_hosts"),
		criUnsupported("workload.log_driver"),
		criUnsupported("workload.resources"),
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
	}
	if infoAvailable {
		observations = append(observations,
			criObserved("workload.user", user),
			criObserved("workload.capabilities", info.RuntimeSpec.Process.Capabilities.Bounding),
			criObserved("workload.readonly_rootfs", info.RuntimeSpec.Linux.ReadonlyRootfs),
			criObserved("workload.mounts", len(mounts)),
			criObserved("workload.devices", len(devices)),
			criObserved("workload.environment", len(env)),
			criObserved("workload.masked_paths", len(info.RuntimeSpec.Linux.MaskedPaths)),
			criObserved("workload.readonly_paths", len(info.RuntimeSpec.Linux.ReadonlyPaths)))
	} else {
		observations = append(observations,
			criUnsupported("workload.user"), criUnsupported("workload.capabilities"),
			criUnsupported("workload.readonly_rootfs"), criUnsupported("workload.mounts"),
			criUnsupported("workload.devices"), criUnsupported("workload.environment"),
			criUnsupported("workload.masked_paths"), criUnsupported("workload.readonly_paths"))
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
	return snapshot.Snapshot{
		Target: target, Workload: workload, Image: image, Observations: observations,
		Coverage: snapshot.BuildCoverage(observations),
		Provenance: snapshot.Provenance{
			Source: snapshot.SourceContainerd, CollectedAt: collectedAt,
			Collector: "containerd-cri-crictl", AmmitVersion: c.AmmitVersion,
			RulesetVersion: c.Ruleset,
		},
	}
}

func redactCRIEnvironment(values []string) []snapshot.EnvironmentValue {
	out := make([]snapshot.EnvironmentValue, 0, len(values))
	for _, value := range values {
		key, content, _ := strings.Cut(value, "=")
		sensitive := secrets.SensitiveKey(key)
		if sensitive {
			content = "[REDACTED]"
		}
		out = append(out, snapshot.EnvironmentValue{
			Key: key, Value: content, Masked: sensitive, Sensitive: sensitive,
		})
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
		Source: "crictl", Confidence: snapshot.ConfidenceLow,
		Detail: "field is unavailable from the selected CRI response",
	}
}

var ErrCRICLIUnavailable = errors.New("crictl is unavailable")
