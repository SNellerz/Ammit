package source

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestKubernetesCollectorNormalizesPodContainer(t *testing.T) {
	collector := &KubernetesCollector{
		Command: writeKubectlStub(t), Namespace: "prod", Selector: "app=api",
	}
	targets, err := collector.Resolve(t.Context(), "api-abc", ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || targets[0].Namespace != "prod" {
		t.Fatalf("unexpected target: %+v", targets)
	}
	snap, err := collector.Collect(t.Context(), targets[0])
	if err != nil {
		t.Fatal(err)
	}
	if snap.Target.Kind != snapshot.SourceKubernetes || snap.Workload.State != "Running" {
		t.Fatalf("snapshot metadata: %+v", snap)
	}
	if !snap.Workload.Privileged || snap.Workload.User != "0" {
		t.Fatalf("security context not normalized: %+v", snap.Workload)
	}
	data, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "secret-value") || !strings.Contains(string(data), "[REDACTED]") {
		t.Fatalf("Kubernetes env leaked: %s", data)
	}
}

func TestKubernetesCollectorSortsAllContainers(t *testing.T) {
	collector := &KubernetesCollector{Command: writeKubectlStub(t)}
	targets, err := collector.Resolve(t.Context(), "*", ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 || strings.HasSuffix(targets[0].URI, "/sidecar") {
		t.Fatalf("container targets not sorted: %+v", targets)
	}
}

func TestKubernetesCollectorRejectsUnknownContainer(t *testing.T) {
	collector := &KubernetesCollector{Command: writeKubectlStub(t)}
	target := snapshot.TargetRef{
		URI: "kubernetes://prod/api-abc/missing", Name: "prod/api-abc/missing",
		Namespace: "prod", Kind: snapshot.SourceKubernetes,
	}
	_, err := collector.Collect(t.Context(), target)
	if err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("unknown container accepted: %v", err)
	}
}

func writeKubectlStub(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "kubectl")
	pod := `{
		"metadata":{"name":"api-abc","namespace":"prod","uid":"pod-uid","labels":{"app":"api"}},
		"spec":{
			"nodeName":"node-1","serviceAccountName":"api","hostNetwork":true,"hostPID":true,
			"containers":[{
				"name":"api","image":"example/api:1","env":[
					{"name":"NORMAL","value":"yes"},{"name":"API_TOKEN","value":"secret-value"},
					{"name":"SECRET_REF","valueFrom":{"secretKeyRef":{"name":"api","key":"token"}}}
				],
				"ports":[{"containerPort":8080,"hostPort":8080,"hostIP":"0.0.0.0","protocol":"TCP"}],
				"securityContext":{"privileged":true,"readOnlyRootFilesystem":true,"runAsUser":0,"capabilities":{"add":["SYS_ADMIN"],"drop":["ALL"]},"seccompProfile":{"type":"RuntimeDefault"}},
				"resources":{"limits":{"memory":"512Mi","cpu":"500m"}},
				"volumeMounts":[{"name":"runtime","mountPath":"/run/containerd/containerd.sock"}]
			},{
				"name":"sidecar","image":"example/sidecar:1","securityContext":{"runAsUser":1000}
			}],
			"volumes":[{"name":"runtime","hostPath":{"path":"/var/run/containerd/containerd.sock","type":"Socket"}}],
			"runtimeClassName":"kata"
		},
		"status":{"phase":"Running","podIP":"10.0.0.1","containerStatuses":[
			{"name":"api","imageID":"containerd://sha256:api","containerID":"containerd://id","ready":true},
			{"name":"sidecar","imageID":"containerd://sha256:sidecar","containerID":"containerd://id2","ready":true}
		]}
	}`
	list := `{"items":[` + pod + `]}`
	script := `#!/bin/sh
case "$*" in
  *"get pods -l app=api"*) echo '` + list + `' ;;
  *"get pods "*) echo '` + list + `' ;;
  *"get pod api-abc"*) echo '` + pod + `' ;;
  *) echo "unexpected kubectl args: $*" >&2; exit 2 ;;
esac
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}
