package source

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestResolvePodmanHostPrecedence(t *testing.T) {
	t.Setenv("CONTAINER_HOST", "unix:///tmp/container.sock")
	t.Setenv("XDG_RUNTIME_DIR", "/tmp/runtime")
	got, err := resolvePodmanHost("")
	if err != nil {
		t.Fatal(err)
	}
	if got != "unix:///tmp/container.sock" {
		t.Fatalf("CONTAINER_HOST host = %q", got)
	}
	got, err = resolvePodmanHost("unix:///tmp/explicit.sock")
	if err != nil || got != "unix:///tmp/explicit.sock" {
		t.Fatalf("explicit host = %q, %v", got, err)
	}
}

func TestResolvePodmanHostUsesRootlessSocket(t *testing.T) {
	t.Setenv("CONTAINER_HOST", "")
	t.Setenv("XDG_RUNTIME_DIR", "/tmp/runtime")
	got, err := resolvePodmanHost("")
	if err != nil {
		t.Fatal(err)
	}
	want := "unix://" + filepath.Join("/tmp/runtime", "podman", "podman.sock")
	if got != want {
		t.Fatalf("host = %q, want %q", got, want)
	}
}

func TestResolvePodmanHostRejectsSSH(t *testing.T) {
	_, err := resolvePodmanHost("ssh://user@example/run/podman.sock")
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("SSH endpoint accepted: %v", err)
	}
}

func TestPodmanObservationsMarkMissingPathsUnsupported(t *testing.T) {
	inspection := &docker.Inspection{ID: "container"}
	inspection.HostConfig.CapDrop = []string{"ALL"}
	normalized := ConvertDocker(inspection, &docker.Info{}, &docker.ImageInspection{}, DockerConvertOptions{})

	normalizePodmanObservations(&normalized, inspection)

	for _, field := range []string{"workload.masked_paths", "workload.readonly_paths"} {
		observation := findObservation(t, normalized.Observations, field)
		if observation.State != snapshot.ObservationUnsupported {
			t.Fatalf("%s = %s, want unsupported", field, observation.State)
		}
	}
	if normalized.Coverage.Overall == snapshot.CoverageComplete {
		t.Fatalf("coverage = complete with missing Podman path lists")
	}
}

func TestPodmanObservationsTreatExplicitPathListsAsObserved(t *testing.T) {
	inspection := &docker.Inspection{ID: "container"}
	inspection.HostConfig.MaskedPaths = []string{}
	inspection.HostConfig.ReadonlyPaths = []string{"/proc/sys"}
	inspection.HostConfig.CapDrop = []string{"ALL"}
	normalized := ConvertDocker(inspection, &docker.Info{}, &docker.ImageInspection{}, DockerConvertOptions{})

	normalizePodmanObservations(&normalized, inspection)

	masked := findObservation(t, normalized.Observations, "workload.masked_paths")
	readonly := findObservation(t, normalized.Observations, "workload.readonly_paths")
	if masked.State != snapshot.ObservationObserved || masked.Value != 0 {
		t.Fatalf("masked observation = %+v", masked)
	}
	if readonly.State != snapshot.ObservationObserved || readonly.Value != 1 {
		t.Fatalf("readonly observation = %+v", readonly)
	}
}

func TestPodmanExpandedCapabilityDropsAreUnsupported(t *testing.T) {
	inspection := &docker.Inspection{ID: "container"}
	inspection.HostConfig.CapDrop = []string{"CHOWN", "DAC_OVERRIDE", "SETUID"}
	normalized := ConvertDocker(inspection, &docker.Info{}, &docker.ImageInspection{}, DockerConvertOptions{})

	normalizePodmanObservations(&normalized, inspection)

	observation := findObservation(t, normalized.Observations, "workload.capabilities")
	if observation.State != snapshot.ObservationUnsupported {
		t.Fatalf("capabilities = %s, want unsupported", observation.State)
	}
}

func findObservation(t *testing.T, observations []snapshot.Observation, field string) snapshot.Observation {
	t.Helper()
	for _, observation := range observations {
		if observation.Field == field {
			return observation
		}
	}
	t.Fatalf("observation %q missing", field)
	return snapshot.Observation{}
}
