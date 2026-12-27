package source

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestComposeCollectorNormalizesDeclaredServices(t *testing.T) {
	command := writeComposeStub(t, composeFixture())
	collector := &ComposeCollector{Command: command}
	targets, err := collector.Resolve(t.Context(), filepath.Join(t.TempDir(), "compose.yaml"), ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].Name != "api" || targets[1].Name != "worker" {
		t.Fatalf("targets not sorted: %+v", targets)
	}
	snap, err := collector.Collect(t.Context(), targets[0])
	if err != nil {
		t.Fatal(err)
	}
	if snap.Target.Kind != snapshot.SourceCompose {
		t.Fatal("snapshot source mismatch")
	}
	if snap.Workload.User != "0" || !snap.Workload.Privileged || !snap.Workload.ReadonlyRootFS {
		t.Fatalf("service security fields missing: %+v", snap.Workload)
	}
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "secret-value") {
		t.Fatalf("Compose secret leaked: %s", data)
	}
	foundUnknown := false
	for _, observation := range snap.Observations {
		if observation.Field == "image.created" && observation.State == snapshot.ObservationNotRequested {
			foundUnknown = true
		}
	}
	if !foundUnknown {
		t.Fatal("live image metadata was not marked unknown")
	}
}

func TestComposeCollectorSelectsService(t *testing.T) {
	command := writeComposeStub(t, composeFixture())
	collector := &ComposeCollector{Command: command}
	targets, err := collector.Resolve(t.Context(), "compose.yaml", ResolveOptions{Selector: "worker"})
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].Name != "worker" {
		t.Fatalf("selector returned %+v", targets)
	}
}

func TestComposeCollectorReportsMissingService(t *testing.T) {
	command := writeComposeStub(t, composeFixture())
	collector := &ComposeCollector{Command: command}
	_, err := collector.Resolve(t.Context(), "compose.yaml", ResolveOptions{Selector: "missing"})
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing service accepted: %v", err)
	}
}

func writeComposeStub(t *testing.T, payload []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "docker")
	script := "#!/bin/sh\ncat <<'EOF'\n" + string(payload) + "\nEOF\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func composeFixture() []byte {
	return []byte(`{
		"name":"demo",
		"services":{
			"worker":{"image":"example/worker:latest","user":"1000","environment":{"NORMAL":"yes"}},
			"api":{
				"image":"example/api:1.0","user":"0","privileged":true,"read_only":true,
				"cap_add":["SYS_ADMIN"],"cap_drop":["ALL"],"security_opt":["no-new-privileges:true"],
				"network_mode":"host","pid":"host",
				"environment":{"NORMAL":"yes","API_TOKEN":"secret-value"},
				"volumes":[{"type":"bind","source":"/var/run/docker.sock","target":"/var/run/docker.sock","read_only":true,"bind":{"propagation":"rshared"}}],
				"ports":[{"target":8080,"published":"8080","host_ip":"0.0.0.0","protocol":"tcp"}],
				"devices":["/dev/fuse:/dev/fuse:rwm"],
				"deploy":{"resources":{"limits":{"memory":"512m","nano_cpus":"0.5","pids":64}}}
			}
		}
	}`)
}
