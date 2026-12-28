package source

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestContainerdCollectorResolvesAndNormalizes(t *testing.T) {
	collector := &ContainerdCollector{Command: writeCRICtlStub(t)}
	targets, err := collector.Resolve(t.Context(), "api", ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := collector.Collect(t.Context(), targets[0])
	if err != nil {
		t.Fatal(err)
	}
	if snap.Target.Kind != snapshot.SourceContainerd || snap.Workload.State != "CONTAINER_RUNNING" {
		t.Fatalf("CRI snapshot metadata missing: %+v", snap)
	}
	if snap.Workload.User != "0" || !snap.Workload.ReadonlyRootFS {
		t.Fatalf("runtime spec fields missing: %+v", snap.Workload)
	}
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "secret-value") || !strings.Contains(string(data), "[REDACTED]") {
		t.Fatalf("CRI environment secret leaked: %s", data)
	}
}

func TestContainerdCollectorListsDeterministically(t *testing.T) {
	collector := &ContainerdCollector{Command: writeCRICtlStub(t)}
	targets, err := collector.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].Name != "api" || targets[1].Name != "worker" {
		t.Fatalf("unexpected target ordering: %+v", targets)
	}
}

func TestContainerdCollectorRejectsAmbiguousID(t *testing.T) {
	collector := &ContainerdCollector{Command: writeCRICtlStub(t)}
	_, err := collector.Resolve(t.Context(), "a", ResolveOptions{})
	if err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("ambiguous ID accepted: %v", err)
	}
}

func TestContainerdEmptyInfoLeavesRuntimeFieldsUnavailable(t *testing.T) {
	collector := &ContainerdCollector{Command: writeCRICtlStub(t)}
	targets, err := collector.Resolve(t.Context(), "worker", ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := collector.Collect(t.Context(), targets[0])
	if err != nil {
		t.Fatal(err)
	}
	if snap.Workload.User != "" || snap.Workload.Namespaces != nil || snap.Workload.Mounts != nil ||
		len(snap.Workload.CapabilitiesAdd) != 0 {
		t.Fatalf("missing runtime spec produced workload values: %+v", snap.Workload)
	}
	for _, field := range []string{
		"workload.user", "workload.readonly_rootfs", "workload.capabilities",
		"workload.mounts", "workload.namespaces",
	} {
		observation := containerdObservation(t, snap.Observations, field)
		if observation.State != snapshot.ObservationUnsupported && observation.State != snapshot.ObservationNotRequested {
			t.Errorf("%s state = %s, want unavailable: %+v", field, observation.State, observation)
		}
	}
}

func TestContainerdOmittedNamespacesAreInferredHostAndRootUsesOCIField(t *testing.T) {
	var info criInfo
	err := json.Unmarshal([]byte(`{
		"runtimeType":"io.containerd.runc.v2",
		"runtimeSpec":{
			"root":{"readonly":true},
			"linux":{"namespaces":[{"type":"mount","path":"/proc/1/ns/mnt"}]}
		}
	}`), &info)
	if err != nil {
		t.Fatal(err)
	}
	snap := (&ContainerdCollector{}).snapshot(snapshot.TargetRef{}, criContainer{}, info, nil, testTime())
	if !snap.Workload.ReadonlyRootFS {
		t.Fatal("root.readonly was not applied")
	}
	for _, namespaceType := range []string{"pid", "network", "ipc", "uts", "user", "cgroup"} {
		if got := snap.Workload.Namespaces[namespaceType]; got != "host" {
			t.Errorf("%s namespace = %q, want host", namespaceType, got)
		}
	}
	observation := containerdObservation(t, snap.Observations, "workload.namespaces")
	if observation.State != snapshot.ObservationInferred || observation.Confidence != snapshot.ConfidenceMedium {
		t.Fatalf("namespace observation = %+v, want inferred/medium", observation)
	}
	rootObservation := containerdObservation(t, snap.Observations, "workload.readonly_rootfs")
	if rootObservation.State != snapshot.ObservationObserved || rootObservation.Value != true {
		t.Fatalf("root observation = %+v, want observed true", rootObservation)
	}
}

func TestContainerdCapabilitiesAreComparedWithDefault(t *testing.T) {
	cases := []struct {
		name, capabilities string
		add, drop          []string
		state              snapshot.ObservationState
	}{
		{"default subset", `{"bounding":["CAP_CHOWN","CAP_NET_RAW","CAP_SETUID"]}`, []string{}, []string{}, snapshot.ObservationObserved},
		{"beyond default", `{"bounding":["CAP_CHOWN","CAP_SYS_MODULE","CAP_SYS_ADMIN"]}`, []string{"CAP_SYS_ADMIN", "CAP_SYS_MODULE"}, []string{}, snapshot.ObservationObserved},
		{"explicitly empty", `{"bounding":[]}`, []string{}, []string{"ALL"}, snapshot.ObservationObserved},
		{"omitted list", `{}`, []string{}, []string{"ALL"}, snapshot.ObservationInferred},
		{"not reported", `null`, []string{}, []string{}, snapshot.ObservationNotRequested},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var info criInfo
			if err := json.Unmarshal([]byte(`{"runtimeSpec":{"process":{"capabilities":`+test.capabilities+`}}}`), &info); err != nil {
				t.Fatal(err)
			}
			snap := (&ContainerdCollector{}).snapshot(snapshot.TargetRef{}, criContainer{}, info, nil, testTime())
			if !reflect.DeepEqual(snap.Workload.CapabilitiesAdd, test.add) || !reflect.DeepEqual(snap.Workload.CapabilitiesDrop, test.drop) {
				t.Fatalf("add = %v, drop = %v", snap.Workload.CapabilitiesAdd, snap.Workload.CapabilitiesDrop)
			}
			if got := containerdObservation(t, snap.Observations, "workload.capabilities").State; got != test.state {
				t.Fatalf("state = %s, want %s", got, test.state)
			}
		})
	}
}

func containerdObservation(t *testing.T, observations []snapshot.Observation, field string) snapshot.Observation {
	t.Helper()
	for _, observation := range observations {
		if observation.Field == field {
			return observation
		}
	}
	t.Fatalf("observation %s missing", field)
	return snapshot.Observation{}
}

func testTime() time.Time {
	return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
}

func writeCRICtlStub(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "crictl")
	script := `#!/bin/sh
case "$*" in
  *"ps -a -o json"*)
    echo '{"containers":[{"id":"aaa111","metadata":{"name":"api"},"podSandboxId":"pod1","image":{"image":"example/api:1"},"imageRef":"sha256:api","state":"CONTAINER_RUNNING"},{"id":"aaa222","metadata":{"name":"worker"},"podSandboxId":"pod2","image":{"image":"example/worker:1"},"imageRef":"sha256:worker","state":"CONTAINER_EXITED"}]}'
    ;;
  *"inspect aaa111 -o json"*)
    echo '{"status":{"id":"aaa111","metadata":{"name":"api"},"podSandboxId":"pod1","image":{"image":"example/api:1"},"imageRef":"sha256:api","state":"CONTAINER_RUNNING"},"info":{"runtimeType":"io.containerd.runc.v2","runtimeSpec":{"process":{"user":{"uid":0},"env":["NORMAL=yes","API_TOKEN=secret-value"],"capabilities":{"bounding":["CAP_SYS_ADMIN"]}},"root":{"readonly":true},"linux":{"maskedPaths":["/proc/kcore"],"readonlyPaths":["/proc/sys"],"namespaces":[{"type":"network","path":"/proc/1/ns/net"}],"devices":[{"path":"/dev/fuse","permissions":"rwm"}]},"mounts":[{"source":"/var/run/containerd/containerd.sock","destination":"/run/containerd/containerd.sock","type":"bind","options":["ro"]}]}}}'
    ;;
  *"inspect aaa222 -o json"*)
    echo '{"status":{"id":"aaa222","metadata":{"name":"worker"},"podSandboxId":"pod2","image":{"image":"example/worker:1"},"imageRef":"sha256:worker","state":"CONTAINER_EXITED"},"info":{}}'
    ;;
  *"images sha256:api -o json"*)
    echo '{"images":[{"id":"sha256:api","repoTags":["example/api:1"],"repoDigests":["example/api@sha256:api"],"username":"1000"}]}'
    ;;
  *)
    echo '{"images":[]}'
    ;;
esac
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}
