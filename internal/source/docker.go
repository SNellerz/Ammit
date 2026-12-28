package source

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/secrets"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

type DockerCollector struct {
	Client       *docker.Client
	AmmitVersion string
	Ruleset      string
}

func (c *DockerCollector) Kind() snapshot.SourceKind { return snapshot.SourceDocker }

func (c *DockerCollector) Resolve(ctx context.Context, target string, opts ResolveOptions) ([]snapshot.TargetRef, error) {
	resolved, err := c.Client.Resolve(ctx, target)
	if err != nil {
		return nil, err
	}
	name := ""
	if len(resolved.Names) > 0 {
		name = strings.TrimPrefix(resolved.Names[0], "/")
	}
	return []snapshot.TargetRef{{
		Kind: snapshot.SourceDocker,
		URI:  "docker://" + resolved.ID,
		Name: name,
	}}, nil
}

func (c *DockerCollector) Collect(ctx context.Context, target snapshot.TargetRef) (snapshot.Snapshot, error) {
	ref := target.Name
	if target.URI != "" && strings.HasPrefix(target.URI, "docker://") {
		ref = strings.TrimPrefix(target.URI, "docker://")
	}
	inspection, err := c.Client.Inspect(ctx, ref)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	info, infoErr := c.Client.Info(ctx)
	var image *docker.ImageInspection
	var imageErr error
	if inspection.Image != "" {
		image, imageErr = c.Client.ImageInspect(ctx, inspection.Image)
	}
	return ConvertDocker(inspection, info, image, DockerConvertOptions{
		Target: target, APIVersion: c.Client.APIVersion(),
		AmmitVersion: c.AmmitVersion, Ruleset: c.Ruleset,
		InfoError: infoErr, ImageError: imageErr, CollectedAt: time.Now().UTC(),
	}), nil
}

type DockerConvertOptions struct {
	Target       snapshot.TargetRef
	APIVersion   string
	AmmitVersion string
	Ruleset      string
	InfoError    error
	ImageError   error
	CollectedAt  time.Time
}

func ConvertDocker(inspection *docker.Inspection, info *docker.Info, image *docker.ImageInspection, options DockerConvertOptions) snapshot.Snapshot {
	if options.CollectedAt.IsZero() {
		options.CollectedAt = time.Now().UTC()
	}
	target := options.Target
	if target.Kind == "" {
		target.Kind = snapshot.SourceDocker
	}
	if target.Name == "" && inspection != nil {
		target.Name = strings.TrimPrefix(inspection.Name, "/")
	}
	if target.URI == "" && inspection != nil {
		target.URI = "docker://" + inspection.ID
	}

	observations := make([]snapshot.Observation, 0, 32)
	workload := (*snapshot.Workload)(nil)
	if inspection != nil {
		workload = dockerWorkload(inspection)
		observations = append(observations, dockerWorkloadObservations(inspection)...)
	} else {
		observations = append(observations, unavailable("workload.identity", "container inspection is unavailable"))
	}

	host := (*snapshot.Host)(nil)
	if info != nil {
		host = dockerHost(info)
		observations = append(observations, observed("host.runtime", "Docker "+info.ServerVersion, "docker /info"),
			observed("host.security_options", info.SecurityOptions, "docker /info"),
			observed("host.cgroup", map[string]string{"version": info.CgroupVersion, "driver": info.CgroupDriver}, "docker /info"),
			observed("host.userns_remap", info.UsernsRemap, "docker /info"),
			observed("host.live_restore", info.LiveRestoreEnabled, "docker /info"),
			observed("host.experimental", info.ExperimentalBuild, "docker /info"),
			observed("host.insecure_registries", info.RegistryConfig.InsecureRegistryCIDRs, "docker /info"),
			observed("host.swarm_state", info.Swarm.LocalNodeState, "docker /info"),
			observed("host.api_exposure", len(info.Warnings), "docker /info"),
			observed("host.resource_controls", len(info.Warnings), "docker /info"))
	} else {
		detail := "Docker daemon info is unavailable"
		if options.InfoError != nil {
			detail = options.InfoError.Error()
		}
		observations = append(observations,
			unavailable("host.runtime", detail),
			unavailable("host.security_options", detail),
			unavailable("host.cgroup", detail),
			unavailable("host.userns_remap", detail),
			unavailable("host.live_restore", detail),
			unavailable("host.experimental", detail),
			unavailable("host.insecure_registries", detail),
			unavailable("host.swarm_state", detail),
			unavailable("host.api_exposure", detail),
			unavailable("host.resource_controls", detail))
	}

	normalizedImage := (*snapshot.Image)(nil)
	if image != nil {
		normalizedImage = dockerImage(image, inspection)
		observations = append(observations,
			observed("image.id", image.ID, "docker image inspect"),
			observed("image.reference", normalizedImage.Reference, "docker image inspect"),
			observed("image.created", image.Created, "docker image inspect"),
			observed("image.user", image.Config.User, "docker image inspect"))
	} else {
		detail := "image inspection is unavailable"
		if options.ImageError != nil {
			detail = options.ImageError.Error()
		}
		observations = append(observations,
			unavailable("image.id", detail),
			unavailable("image.reference", detail),
			unavailable("image.created", detail),
			unavailable("image.user", detail))
	}

	return snapshot.Snapshot{
		Target: target, Workload: workload, Host: host, Image: normalizedImage,
		Observations: observations, Coverage: snapshot.BuildCoverage(observations),
		Provenance: snapshot.Provenance{
			Source: snapshot.SourceDocker, CollectedAt: options.CollectedAt,
			Collector: "docker-engine-api", APIVersion: options.APIVersion,
			AmmitVersion: options.AmmitVersion, RulesetVersion: options.Ruleset,
		},
	}
}

func dockerWorkload(inspection *docker.Inspection) *snapshot.Workload {
	namespaces := map[string]string{
		"network": inspection.HostConfig.NetworkMode,
		"pid":     inspection.HostConfig.PidMode,
		"ipc":     inspection.HostConfig.IpcMode,
		"uts":     inspection.HostConfig.UTSMode,
		"user":    inspection.HostConfig.UsernsMode,
		"cgroup":  inspection.HostConfig.CgroupnsMode,
	}
	mounts := make([]snapshot.Mount, 0, len(inspection.Mounts))
	for _, mount := range inspection.Mounts {
		mounts = append(mounts, snapshot.Mount{
			Type: mount.Type, Source: mount.Source, Destination: mount.Destination,
			Mode: mount.Mode, ReadOnly: !mount.RW, Propagation: mount.Propagation,
		})
	}
	devices := make([]snapshot.Device, 0, len(inspection.HostConfig.Devices)+len(inspection.HostConfig.DeviceCgroupRules))
	for _, device := range inspection.HostConfig.Devices {
		devices = append(devices, snapshot.Device{
			HostPath: device.PathOnHost, ContainerPath: device.PathInContainer,
			Permissions: device.CgroupPermissions,
		})
	}
	for _, rule := range inspection.HostConfig.DeviceCgroupRules {
		devices = append(devices, snapshot.Device{CgroupRule: rule})
	}
	ports := make([]snapshot.Port, 0)
	containerPorts := make([]string, 0, len(inspection.HostConfig.PortBindings))
	for port := range inspection.HostConfig.PortBindings {
		containerPorts = append(containerPorts, port)
	}
	sort.Strings(containerPorts)
	for _, containerPort := range containerPorts {
		for _, binding := range inspection.HostConfig.PortBindings[containerPort] {
			hostPort := binding.HostPort
			if hostPort == "" {
				// An empty host port is published on an ephemeral port.
				hostPort = "0"
			}
			ports = append(ports, snapshot.Port{
				Container: containerPort, HostIP: binding.HostIP, Host: hostPort,
			})
		}
	}

	environment := make([]snapshot.EnvironmentValue, 0, len(inspection.Config.Env))
	for _, entry := range inspection.Config.Env {
		key, value, _ := strings.Cut(entry, "=")
		environment = append(environment, environmentValue(key, value))
	}
	command := append([]string(nil), inspection.Config.Entrypoint...)
	command = append(command, inspection.Config.Cmd...)

	return &snapshot.Workload{
		Identity: inspection.ID, ImageRef: inspection.Config.Image, ImageID: inspection.Image,
		Runtime: inspection.HostConfig.Runtime, State: inspection.State.Status,
		User: inspection.Config.User, Privileged: inspection.HostConfig.Privileged,
		ReadonlyRootFS:   inspection.HostConfig.ReadonlyRootfs,
		CapabilitiesAdd:  append([]string(nil), inspection.HostConfig.CapAdd...),
		CapabilitiesDrop: append([]string(nil), inspection.HostConfig.CapDrop...),
		SecurityOptions:  append([]string(nil), inspection.HostConfig.SecurityOpt...),
		AppArmorProfile:  inspection.AppArmorProfile, Namespaces: namespaces, Mounts: mounts,
		MaskedPaths:   dockerPathList(inspection.HostConfig.MaskedPaths, inspection.MaskedPaths),
		ReadonlyPaths: dockerPathList(inspection.HostConfig.ReadonlyPaths, inspection.ReadonlyPaths),
		Devices:       devices, Ports: ports, ExtraHosts: append([]string(nil), inspection.HostConfig.ExtraHosts...),
		PublishAllPorts: inspection.HostConfig.PublishAllPorts, LogDriver: inspection.HostConfig.LogConfig.Type,
		Sysctls: cloneStringMap(inspection.HostConfig.Sysctls), OOMKillDisable: inspection.HostConfig.OomKillDisable,
		Environment: environment,
		Resources: snapshot.ResourceLimits{
			MemoryBytes: inspection.HostConfig.Memory,
			NanoCPUs: cpuLimit(inspection.HostConfig.NanoCpus,
				inspection.HostConfig.CPUQuota, inspection.HostConfig.CPUPeriod),
			PIDs: inspection.HostConfig.PidsLimit, OOMScoreAdjust: inspection.HostConfig.OomScoreAdj,
		},
		Command: secrets.MaskArgs(command), CommandCredential: secrets.HasCredentialArgs(command),
		PrimaryGroup: primaryGroup(inspection.Config.User), SupplementalGroups: append([]string(nil), inspection.HostConfig.GroupAdd...),
	}
}

func dockerPathList(hostConfig, topLevel []string) []string {
	if hostConfig != nil {
		return append([]string(nil), hostConfig...)
	}
	return append([]string(nil), topLevel...)
}

func cloneStringMap(values map[string]string) map[string]string {
	if values == nil {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func dockerWorkloadObservations(inspection *docker.Inspection) []snapshot.Observation {
	source := "docker container inspect"
	return []snapshot.Observation{
		observed("workload.identity", inspection.ID, source),
		observed("workload.image_ref", inspection.Config.Image, source),
		observed("workload.runtime", inspection.HostConfig.Runtime, source),
		observed("workload.state", inspection.State.Status, source),
		observed("workload.user", inspection.Config.User, source),
		observed("workload.privileged", inspection.HostConfig.Privileged, source),
		observed("workload.capabilities", map[string][]string{
			"add": inspection.HostConfig.CapAdd, "drop": inspection.HostConfig.CapDrop,
		}, source),
		observed("workload.security_options", inspection.HostConfig.SecurityOpt, source),
		observed("workload.readonly_rootfs", inspection.HostConfig.ReadonlyRootfs, source),
		observed("workload.mounts", len(inspection.Mounts), source),
		observed("workload.devices", len(inspection.HostConfig.Devices)+len(inspection.HostConfig.DeviceCgroupRules), source),
		observed("workload.namespaces", map[string]string{
			"network": inspection.HostConfig.NetworkMode, "pid": inspection.HostConfig.PidMode,
		}, source),
		observed("workload.ports", len(inspection.HostConfig.PortBindings), source),
		observed("workload.resources", map[string]any{
			"memory": inspection.HostConfig.Memory, "nano_cpus": inspection.HostConfig.NanoCpus,
			"pids": inspection.HostConfig.PidsLimit,
		}, source),
		observed("workload.resources.pids", inspection.HostConfig.PidsLimit, source),
		observed("workload.resources.memory", inspection.HostConfig.Memory, source),
		observed("workload.resources.oom_kill", inspection.HostConfig.OomKillDisable, source),
		observed("workload.resources.oom_score", inspection.HostConfig.OomScoreAdj, source),
		observed("workload.resources.cpu", cpuLimit(inspection.HostConfig.NanoCpus,
			inspection.HostConfig.CPUQuota, inspection.HostConfig.CPUPeriod), source),
		observed("workload.environment", len(inspection.Config.Env), source),
		observed("workload.command", len(inspection.Config.Entrypoint)+len(inspection.Config.Cmd), source),
		observed("workload.device_cgroup_rules", len(inspection.HostConfig.DeviceCgroupRules), source),
		groupObservation(inspection.Config.User, primaryGroup(inspection.Config.User), inspection.HostConfig.GroupAdd, source),
		observed("workload.masked_paths", len(inspection.MaskedPaths), source),
		observed("workload.readonly_paths", len(inspection.ReadonlyPaths), source),
		observed("workload.sysctls", len(inspection.HostConfig.Sysctls), source),
		observed("workload.apparmor_profile", inspection.AppArmorProfile, source),
		observed("workload.publish_all_ports", inspection.HostConfig.PublishAllPorts, source),
		observed("workload.extra_hosts", len(inspection.HostConfig.ExtraHosts), source),
		observed("workload.log_driver", inspection.HostConfig.LogConfig.Type, source),
	}
}

func dockerHost(info *docker.Info) *snapshot.Host {
	runtimes := make(map[string]string, len(info.Runtimes))
	for name, runtime := range info.Runtimes {
		runtimes[name] = runtime.Path
	}
	rootless := false
	for _, option := range info.SecurityOptions {
		if strings.Contains(strings.ToLower(option), "name=rootless") {
			rootless = true
			break
		}
	}
	return &snapshot.Host{
		Runtime: "docker", ServerVersion: info.ServerVersion, OperatingSystem: info.OperatingSystem,
		KernelVersion: info.KernelVersion, CgroupVersion: info.CgroupVersion, CgroupDriver: info.CgroupDriver,
		DefaultRuntime: info.DefaultRuntime, SecurityOptions: append([]string(nil), info.SecurityOptions...),
		LiveRestoreEnabled: info.LiveRestoreEnabled, UserNSRemap: info.UsernsRemap,
		Rootless: rootless, Experimental: info.ExperimentalBuild, Runtimes: runtimes,
	}
}

func dockerImage(image *docker.ImageInspection, inspection *docker.Inspection) *snapshot.Image {
	reference := ""
	if inspection != nil {
		reference = inspection.Config.Image
	}
	return &snapshot.Image{
		ID: image.ID, Reference: reference, RepoTags: append([]string(nil), image.RepoTags...),
		RepoDigests: append([]string(nil), image.RepoDigests...), Created: image.Created,
		Architecture: image.Architecture, OS: image.Os,
		Labels: copyMap(image.Config.Labels), User: image.Config.User,
		Environment: redactEnvironment(image.Config.Env),
	}
}

func redactEnvironment(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		key, content, found := strings.Cut(value, "=")
		if found {
			value = key + "=" + environmentValue(key, content).Value
		}
		out = append(out, value)
	}
	return out
}

func observed(field string, value any, source string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationObserved, Value: value,
		Source: source, Confidence: snapshot.ConfidenceDefinitive,
	}
}

func unavailable(field, detail string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationUnsupported,
		Confidence: snapshot.ConfidenceLow, Detail: detail,
	}
}

func copyMap(values map[string]string) map[string]string {
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func (c *DockerCollector) String() string {
	return fmt.Sprintf("docker collector (api %s)", c.Client.APIVersion())
}
