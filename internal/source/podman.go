package source

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

type PodmanCollector struct {
	Client       *docker.Client
	AmmitVersion string
	Ruleset      string
}

func NewPodmanCollector(host string, timeout docker.Option, ammitVersion, ruleset string) (*PodmanCollector, error) {
	resolved, err := resolvePodmanHost(host)
	if err != nil {
		return nil, err
	}
	client, err := docker.New(resolved, timeout)
	if err != nil {
		return nil, err
	}
	return &PodmanCollector{
		Client: client, AmmitVersion: ammitVersion, Ruleset: ruleset,
	}, nil
}

func resolvePodmanHost(host string) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		host = strings.TrimSpace(os.Getenv("CONTAINER_HOST"))
	}
	if host != "" {
		return normalizePodmanSSH(host)
	}
	if runtimeDir := strings.TrimSpace(os.Getenv("XDG_RUNTIME_DIR")); runtimeDir != "" {
		return "unix://" + filepath.Join(runtimeDir, "podman", "podman.sock"), nil
	}
	return "unix:///run/podman/podman.sock", nil
}

func normalizePodmanSSH(host string) (string, error) {
	if strings.HasPrefix(host, "ssh://") {
		parsed, err := url.Parse(host)
		if err != nil {
			return "", fmt.Errorf("parse Podman host: %w", err)
		}
		if parsed.Host == "" {
			return "", fmt.Errorf("invalid Podman SSH host %q", host)
		}
		return "", fmt.Errorf("Podman SSH endpoint %q is not supported; expose a local Podman API socket instead", host)
	}
	return host, nil
}

func (c *PodmanCollector) Kind() snapshot.SourceKind { return snapshot.SourcePodman }

func (c *PodmanCollector) Resolve(ctx context.Context, target string, opts ResolveOptions) ([]snapshot.TargetRef, error) {
	dockerCollector := &DockerCollector{Client: c.Client}
	targets, err := dockerCollector.Resolve(ctx, target, opts)
	if err != nil {
		return nil, err
	}
	for i := range targets {
		targets[i].Kind = snapshot.SourcePodman
		targets[i].URI = "podman://" + strings.TrimPrefix(targets[i].URI, "docker://")
	}
	return targets, nil
}

func (c *PodmanCollector) Collect(ctx context.Context, target snapshot.TargetRef) (snapshot.Snapshot, error) {
	ref := target.Name
	if strings.HasPrefix(target.URI, "podman://") {
		ref = strings.TrimPrefix(target.URI, "podman://")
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
	normalized := ConvertPodman(inspection, info, image, DockerConvertOptions{
		Target: target, APIVersion: c.Client.APIVersion(),
		AmmitVersion: c.AmmitVersion, Ruleset: c.Ruleset,
		InfoError: infoErr, ImageError: imageErr,
	})
	return normalized, nil
}

func ConvertPodman(inspection *docker.Inspection, info *docker.Info, image *docker.ImageInspection, options DockerConvertOptions) snapshot.Snapshot {
	normalized := ConvertDocker(inspection, info, image, options)
	normalized.Target.Kind = snapshot.SourcePodman
	if inspection != nil {
		normalized.Target.URI = "podman://" + inspection.ID
	}
	normalized.Provenance.Source = snapshot.SourcePodman
	normalized.Provenance.Collector = "podman-docker-compatible-api"
	if normalized.Host != nil {
		normalized.Host.Runtime = "podman"
	}
	if normalized.Workload != nil && normalized.Workload.Runtime == "oci" {
		// Podman always reports this placeholder, never the runtime in use.
		normalized.Workload.Runtime = ""
	}
	normalizePodmanObservations(&normalized, inspection)
	return normalized
}

func normalizePodmanObservations(normalized *snapshot.Snapshot, inspection *docker.Inspection) {
	if inspection == nil || normalized == nil {
		return
	}
	normalizePodmanPathObservation(normalized, "workload.masked_paths", inspection.HostConfig.MaskedPaths, inspection.MaskedPaths)
	normalizePodmanPathObservation(normalized, "workload.readonly_paths", inspection.HostConfig.ReadonlyPaths, inspection.ReadonlyPaths)

	if normalized.Host != nil {
		replacePodmanObservation(normalized, podmanUnsupportedObservation(
			"host.api_exposure", "Podman info does not report how the API is exposed",
		))
	}

	if len(inspection.HostConfig.CapDrop) > 0 && !hasDropAll(inspection.HostConfig.CapDrop) {
		replacePodmanObservation(normalized, podmanUnsupportedObservation(
			"workload.capabilities",
			"Podman reports individual capability drops, but the compatible API does not expose the effective capability set",
		))
	}
	if normalized.Workload != nil && normalized.Workload.Runtime == "" {
		replacePodmanObservation(normalized, podmanUnsupportedObservation(
			"workload.runtime",
			"the Podman container response does not report an OCI runtime",
		))
	}
}

func normalizePodmanPathObservation(normalized *snapshot.Snapshot, field string, hostConfigPaths, topLevelPaths []string) {
	paths := hostConfigPaths
	if paths == nil {
		paths = topLevelPaths
	}
	if paths == nil {
		replacePodmanObservation(normalized, podmanUnsupportedObservation(
			field, "the Podman container response does not include this path list",
		))
		return
	}
	replacePodmanObservation(normalized, snapshot.Observation{
		Field: field, State: snapshot.ObservationObserved, Value: len(paths),
		Source: "podman container inspect", Confidence: snapshot.ConfidenceDefinitive,
	})
}

func replacePodmanObservation(normalized *snapshot.Snapshot, replacement snapshot.Observation) {
	for i := range normalized.Observations {
		if normalized.Observations[i].Field == replacement.Field {
			normalized.Observations[i] = replacement
			normalized.Coverage = snapshot.BuildCoverage(normalized.Observations)
			return
		}
	}
	normalized.Observations = append(normalized.Observations, replacement)
	normalized.Coverage = snapshot.BuildCoverage(normalized.Observations)
}

func podmanUnsupportedObservation(field, detail string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationUnsupported,
		Confidence: snapshot.ConfidenceHigh, Source: "podman container inspect", Detail: detail,
	}
}

func hasDropAll(capabilities []string) bool {
	for _, capability := range capabilities {
		name := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(capability)), "CAP_")
		if name == "ALL" {
			return true
		}
	}
	return false
}

func (c *PodmanCollector) List(ctx context.Context) ([]snapshot.TargetRef, error) {
	containers, err := c.Client.List(ctx, true)
	if err != nil {
		return nil, err
	}
	targets := make([]snapshot.TargetRef, 0, len(containers))
	for _, container := range containers {
		name := container.ID
		if len(container.Names) > 0 {
			name = strings.TrimPrefix(container.Names[0], "/")
		}
		targets = append(targets, snapshot.TargetRef{
			Kind: snapshot.SourcePodman, URI: "podman://" + container.ID, Name: name,
		})
	}
	sort.SliceStable(targets, func(i, j int) bool {
		if targets[i].Name == targets[j].Name {
			return targets[i].URI < targets[j].URI
		}
		return targets[i].Name < targets[j].Name
	})
	return targets, nil
}
