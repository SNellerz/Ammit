package attackpath

import (
	"testing"

	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestBuildPrivilegedHostImpactPath(t *testing.T) {
	graph := Build(snapshot.Snapshot{
		Target:   snapshot.TargetRef{Kind: snapshot.SourceDocker},
		Coverage: snapshot.Coverage{Confidence: snapshot.ConfidenceDefinitive},
	}, []scan.Finding{{
		ID: "AMMIT-PRIV-001", Status: scan.StatusFail, Severity: scan.SeverityCritical,
	}})
	if len(graph.Paths) == 0 {
		t.Fatal("privileged workload produced no attack path")
	}
	path := graph.Paths[0]
	if path.Severity != scan.SeverityCritical || path.Confidence != snapshot.ConfidenceDefinitive {
		t.Fatalf("unexpected path scoring: %+v", path)
	}
	if path.Nodes[0].ID != "workload" || path.Nodes[len(path.Nodes)-1].Kind != NodeImpact {
		t.Fatalf("invalid path shape: %+v", path.Nodes)
	}
}

func TestBuildIgnoresPassAndUnconnectedFindings(t *testing.T) {
	graph := Build(snapshot.Snapshot{
		Coverage: snapshot.Coverage{Confidence: snapshot.ConfidenceHigh},
	}, []scan.Finding{
		{ID: "AMMIT-PRIV-001", Status: scan.StatusPass},
		{ID: "AMMIT-IMG-003", Status: scan.StatusFail},
	})
	if len(graph.Paths) != 0 || len(graph.Edges) != 0 {
		t.Fatalf("inactive/unconnected findings produced graph: %+v", graph)
	}
}

func TestBuildRuntimeSocketPath(t *testing.T) {
	graph := Build(snapshot.Snapshot{
		Target:   snapshot.TargetRef{Kind: snapshot.SourceKubernetes},
		Coverage: snapshot.Coverage{Confidence: snapshot.ConfidenceHigh},
	}, []scan.Finding{{
		ID: "AMMIT-MOUNT-001", Status: scan.StatusFail,
		Evidence: map[string]any{"source": "/var/run/docker.sock"},
	}})
	foundCluster := false
	for _, path := range graph.Paths {
		for _, node := range path.Nodes {
			if node.ID == "runtime-control" {
				foundCluster = true
			}
		}
	}
	if !foundCluster {
		t.Fatalf("runtime socket path missing: %+v", graph.Paths)
	}
}
