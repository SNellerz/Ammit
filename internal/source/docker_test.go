package source

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestConvertDockerBuildsCoveredRedactedSnapshot(t *testing.T) {
	inspection := &docker.Inspection{
		ID:    "abc",
		Name:  "/api",
		Image: "sha256:abc",
	}
	inspection.Config.Image = "example/api:1"
	inspection.Config.User = "1000"
	inspection.Config.Env = []string{"NORMAL=yes", "API_TOKEN=do-not-leak"}
	inspection.State.Status = "running"
	inspection.HostConfig.ReadonlyRootfs = true
	inspection.HostConfig.CapDrop = []string{"ALL"}
	inspection.HostConfig.PortBindings = map[string][]docker.PortBinding{
		"8080/tcp": {{HostIP: "127.0.0.1", HostPort: "8080"}},
	}
	info := &docker.Info{ServerVersion: "27.0", CgroupVersion: "2", CgroupDriver: "systemd"}
	image := &docker.ImageInspection{ID: "sha256:abc", Created: "2026-01-01T00:00:00Z"}
	image.Config.Env = []string{"PASSWORD=also-secret", "VISIBLE=true"}

	converted := ConvertDocker(inspection, info, image, DockerConvertOptions{
		Target:     snapshot.TargetRef{Kind: snapshot.SourceDocker, Name: "api"},
		APIVersion: "v1.43", AmmitVersion: "test", Ruleset: "test",
		CollectedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
	})
	if converted.Coverage.Overall != snapshot.CoverageComplete {
		t.Fatalf("coverage = %s, want complete: %+v", converted.Coverage.Overall, converted.Coverage)
	}
	if converted.Workload == nil || len(converted.Workload.Environment) != 2 {
		t.Fatalf("workload missing: %+v", converted.Workload)
	}
	encoded, err := json.Marshal(converted)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "do-not-leak") || strings.Contains(string(encoded), "also-secret") {
		t.Fatalf("snapshot leaked secret: %s", encoded)
	}
	if !strings.Contains(string(encoded), "[REDACTED]") {
		t.Fatalf("snapshot did not retain redaction marker: %s", encoded)
	}
}

func TestConvertDockerMarksPartialCollectionExplicitly(t *testing.T) {
	inspection := &docker.Inspection{ID: "abc", Name: "/api"}
	converted := ConvertDocker(inspection, nil, nil, DockerConvertOptions{
		InfoError: errTest("info denied"), ImageError: errTest("image denied"),
	})
	if converted.Coverage.Overall != snapshot.CoveragePartial {
		t.Fatalf("coverage = %s, want partial: %+v", converted.Coverage.Overall, converted.Coverage)
	}
	if len(converted.Coverage.Unknowns) != 13 {
		t.Fatalf("unknown count = %d, want 13: %+v", len(converted.Coverage.Unknowns), converted.Coverage.Unknowns)
	}
}

type errTest string

func (e errTest) Error() string { return string(e) }
