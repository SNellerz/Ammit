package source

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func writeCRICtlStub(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "crictl")
	script := `#!/bin/sh
case "$*" in
  *"ps -a -o json"*)
    echo '{"containers":[{"id":"aaa111","metadata":{"name":"api"},"podSandboxId":"pod1","image":{"image":"example/api:1"},"imageRef":"sha256:api","state":"CONTAINER_RUNNING"},{"id":"aaa222","metadata":{"name":"worker"},"podSandboxId":"pod2","image":{"image":"example/worker:1"},"imageRef":"sha256:worker","state":"CONTAINER_EXITED"}]}'
    ;;
  *"inspect aaa111 -o json"*)
    echo '{"status":{"id":"aaa111","metadata":{"name":"api"},"podSandboxId":"pod1","image":{"image":"example/api:1"},"imageRef":"sha256:api","state":"CONTAINER_RUNNING"},"info":{"runtimeType":"io.containerd.runc.v2","runtimeSpec":{"process":{"user":{"uid":0},"env":["NORMAL=yes","API_TOKEN=secret-value"],"capabilities":{"bounding":["CAP_SYS_ADMIN"]}},"linux":{"readonlyRootfs":true,"maskedPaths":["/proc/kcore"],"readonlyPaths":["/proc/sys"],"namespaces":[{"type":"network","path":"/proc/1/ns/net"}],"devices":[{"path":"/dev/fuse","permissions":"rwm"}]},"mounts":[{"source":"/var/run/containerd/containerd.sock","destination":"/run/containerd/containerd.sock","type":"bind","options":["ro"]}]}}}'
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
