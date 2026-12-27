package source

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestComposeSnapshotNormalizesRenderedShapesAndAvailability(t *testing.T) {
	var service composeService
	if err := json.Unmarshal([]byte(`{
			"image":"example/edge:1",
			"devices":[
				"/dev/fuse:/dev/fuse:rwm",
				{"source":"/dev/mem","target":"/dev/mem","permissions":"r"}
			],
			"extra_hosts":["gateway=host-gateway"],
			"pids_limit":64,
			"mem_limit":"67108864",
			"ports":[{"target":8080,"published":"8080","protocol":"tcp"}]
		}`), &service); err != nil {
		t.Fatal(err)
	}
	snap := (&ComposeCollector{}).snapshot(snapshot.TargetRef{Name: "edge"}, "demo", service, time.Now())
	if len(snap.Workload.Devices) != 2 || snap.Workload.Devices[1].HostPath != "/dev/mem" || snap.Workload.Devices[1].Permissions != "r" {
		t.Fatalf("devices not normalized: %+v", snap.Workload.Devices)
	}
	if len(snap.Workload.ExtraHosts) != 1 || snap.Workload.ExtraHosts[0] != "gateway=host-gateway" {
		t.Fatalf("extra hosts not normalized: %+v", snap.Workload.ExtraHosts)
	}
	if snap.Workload.Resources.PIDs == nil || *snap.Workload.Resources.PIDs != 64 || snap.Workload.Resources.MemoryBytes != 67108864 {
		t.Fatalf("service limits not normalized: %+v", snap.Workload.Resources)
	}
	if len(snap.Workload.Ports) != 1 || snap.Workload.Ports[0].Host != "8080" {
		t.Fatalf("published port not normalized: %+v", snap.Workload.Ports)
	}
	for _, field := range []string{"workload.user", "workload.masked_paths", "workload.readonly_paths"} {
		found := false
		for _, observation := range snap.Observations {
			if observation.Field == field {
				found = true
				if observation.State != snapshot.ObservationUnsupported {
					t.Fatalf("%s availability: %+v", field, observation)
				}
			}
		}
		if !found {
			t.Fatalf("%s observation missing", field)
		}
	}
}

func TestNormalizeComposeExtraHostsMap(t *testing.T) {
	hosts := normalizeComposeExtraHosts(json.RawMessage(`{"gateway":"host-gateway"}`))
	if len(hosts) != 1 || hosts[0] != "gateway=host-gateway" {
		t.Fatalf("map extra hosts not normalized: %v", hosts)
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
