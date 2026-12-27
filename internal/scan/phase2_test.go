package scan

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/SNellerz/Ammit/internal/docker"
)

func inspectionFixture(t *testing.T, body string) *docker.Inspection {
	t.Helper()
	var ins docker.Inspection
	if err := json.Unmarshal([]byte(body), &ins); err != nil {
		t.Fatal(err)
	}
	return &ins
}

func TestPhase2ContainerRules(t *testing.T) {
	ins := inspectionFixture(t, `{
		"AppArmorProfile":"",
		"Config":{"Image":"registry/app:latest","Env":["API_TOKEN=do-not-include-value","NORMAL=yes"]},
		"HostConfig":{
			"UsernsMode":"host","CgroupnsMode":"host","PidMode":"container:peer","NetworkMode":"container:peer",
			"PidsLimit":null,"OomKillDisable":true,"Memory":0,
			"MaskedPaths":[],"ReadonlyPaths":[],"Sysctls":{"net.ipv4.ip_forward":"1"},
			"LogConfig":{"Type":"none"},"PublishAllPorts":true,
			"ExtraHosts":["host.docker.internal:host-gateway"],"Runtime":"custom",
			"CapAdd":["NET_RAW"],
			"Devices":[{"PathOnHost":"/dev/mem"},{"PathOnHost":"/dev/sda"},{"PathOnHost":"/dev/kvm"},{"PathOnHost":"/dev/ttyUSB0"}]
		},
		"Mounts":[{"Type":"bind","Source":"/data","Destination":"/data","RW":true,"Propagation":"rshared"}]
	}`)
	info := &docker.Info{DefaultRuntime: "runc", Runtimes: map[string]docker.Runtime{"runsc": {Path: "runsc"}}, SecurityOptions: []string{"name=apparmor"}}
	findings := Run(&Target{Inspection: ins, Info: info}, RunOptions{IncludePass: true}).Findings
	for _, id := range []string{
		"AMMIT-NS-005", "AMMIT-NS-006", "AMMIT-NS-007",
		"AMMIT-FS-002", "AMMIT-MOUNT-010",
		"AMMIT-RES-001", "AMMIT-RES-002", "AMMIT-RES-003",
		"AMMIT-SECOPT-006", "AMMIT-SECOPT-007", "AMMIT-LOG-001", "AMMIT-RT-001",
		"AMMIT-ENV-001", "AMMIT-IMG-001", "AMMIT-NET-003", "AMMIT-NET-004",
		"AMMIT-CAP-004", "AMMIT-DEV-001", "AMMIT-DEV-002", "AMMIT-DEV-003", "AMMIT-DEV-004",
	} {
		if !findingID(findings, id) {
			t.Errorf("missing %s in %+v", id, findings)
		}
	}
	for _, finding := range findings {
		if finding.ID == "AMMIT-ENV-001" {
			if finding.Detail == "" || finding.Evidence["key"] != "API_TOKEN" {
				t.Fatalf("secret evidence is not structured: %+v", finding)
			}
			for _, value := range finding.Evidence {
				if value == "do-not-include-value" {
					t.Fatal("secret value leaked into evidence")
				}
			}
		}
	}
}

func TestPhase2ImageRules(t *testing.T) {
	ins := &docker.Inspection{}
	ins.Config.Image = "registry/app:1.0"
	image := &docker.ImageInspection{Created: "2020-01-01T00:00:00Z"}
	now := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	findings := Run(&Target{Inspection: ins, Image: image}, RunOptions{
		IncludePass: true, ImageMaxAge: 180 * 24 * time.Hour, Now: now,
	}).Findings
	for _, id := range []string{"AMMIT-IMG-002", "AMMIT-IMG-003"} {
		if !findingID(findings, id) {
			t.Errorf("missing %s", id)
		}
	}
	old := findFinding(findings, "AMMIT-IMG-003")
	if old == nil || old.Severity != SeverityLow || old.Evidence["max_age_days"] != int64(180) {
		t.Fatalf("unexpected old-image finding: %+v", old)
	}
}

func TestPhase2HostRules(t *testing.T) {
	info := &docker.Info{
		CgroupVersion: "1", ExperimentalBuild: true, LiveRestoreEnabled: false,
		RegistryConfig: docker.RegistryConfig{InsecureRegistryCIDRs: []string{"10.0.0.0/8"}},
		Swarm:          docker.SwarmInfo{LocalNodeState: "active", ControlAvailable: true},
	}
	findings := Run(&Target{Info: info}, RunOptions{IncludePass: true}).Findings
	for n := 1; n <= 8; n++ {
		id := "AMMIT-HOST-00" + string(rune('0'+n))
		if !findingID(findings, id) {
			t.Errorf("missing %s in %+v", id, findings)
		}
	}
}

func TestExpandedSensitivePaths(t *testing.T) {
	for _, path := range []string{
		"/run/crio/crio.sock", "/var/run/crio/crio.sock", "/run/k3s/containerd/containerd.sock",
		"/etc/kubernetes", "/var/lib/etcd", "/var/lib/containerd", "/home", "/usr", "/lib", "/lib64", "/bin", "/sbin", "/var/log", "/etc/shadow",
	} {
		if _, ok := matchSensitive(path); !ok {
			t.Errorf("expected %q to be sensitive", path)
		}
	}
}

func findingID(findings []Finding, id string) bool { return findFinding(findings, id) != nil }

func findFinding(findings []Finding, id string) *Finding {
	for i := range findings {
		if findings[i].ID == id && findings[i].Status != StatusPass {
			return &findings[i]
		}
	}
	return nil
}
