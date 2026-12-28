// Package attackpath derives bounded, evidence-backed attack paths from audit
// snapshots and findings.
package attackpath

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

const maxPaths = 16
const maxEdges = 6

type NodeKind string

const (
	NodeExposure   NodeKind = "exposure"
	NodePrimitive  NodeKind = "primitive"
	NodeCredential NodeKind = "credential"
	NodeHost       NodeKind = "host"
	NodeCluster    NodeKind = "cluster"
	NodeImpact     NodeKind = "impact"
)

type Node struct {
	ID          string   `json:"id"`
	Kind        NodeKind `json:"kind"`
	Description string   `json:"description"`
	FindingIDs  []string `json:"finding_ids,omitempty"`
}

type Edge struct {
	From       string              `json:"from"`
	To         string              `json:"to"`
	RuleID     string              `json:"rule_id,omitempty"`
	Confidence snapshot.Confidence `json:"confidence" jsonschema:"enum=definitive|high|medium|low"`
	Detail     string              `json:"detail"`
}

type Path struct {
	ID         string              `json:"id"`
	Severity   scan.Severity       `json:"severity" jsonschema:"enum=CRITICAL|HIGH|MEDIUM|LOW|INFO"`
	Confidence snapshot.Confidence `json:"confidence" jsonschema:"enum=definitive|high|medium|low"`
	Nodes      []Node              `json:"nodes"`
	Edges      []Edge              `json:"edges"`
	FindingIDs []string            `json:"finding_ids"`
	Impact     string              `json:"impact"`
}

type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
	Paths []Path `json:"paths"`
}

func Build(snap snapshot.Snapshot, findings []scan.Finding) Graph {
	active := make(map[string][]scan.Finding)
	for _, finding := range findings {
		if finding.Status == scan.StatusFail || finding.Status == scan.StatusError {
			active[finding.ID] = append(active[finding.ID], finding)
		}
	}
	edges := []Edge{}
	nodes := []Node{
		{ID: "workload", Kind: NodeExposure, Description: "audited workload"},
	}
	add := func(id string, kind NodeKind, description string, findingIDs ...string) {
		nodes = append(nodes, Node{ID: id, Kind: kind, Description: description, FindingIDs: append([]string(nil), findingIDs...)})
	}
	edge := func(from, to, ruleID, detail string, confidence snapshot.Confidence) {
		edges = append(edges, Edge{From: from, To: to, RuleID: ruleID, Detail: detail, Confidence: confidence})
	}

	if hasRule(active, "AMMIT-PRIV-001") {
		add("privileged", NodePrimitive, "privileged container capability", "AMMIT-PRIV-001")
		edge("workload", "privileged", "AMMIT-PRIV-001", "privileged mode broadens host-visible kernel access", snap.Confidence())
	}
	if hasRule(active, "AMMIT-K8S-006") {
		add("host-process", NodePrimitive, "Windows HostProcess container", "AMMIT-K8S-006")
		edge("workload", "host-process", "AMMIT-K8S-006", "the process runs directly on the node", snap.Confidence())
	}
	if hasRule(active, "AMMIT-NS-001") || hasRule(active, "AMMIT-NS-002") || hasRule(active, "AMMIT-NS-003") {
		add("host-namespace", NodePrimitive, "host namespace access", matchingIDs(active, "AMMIT-NS-001", "AMMIT-NS-002", "AMMIT-NS-003")...)
		edge("workload", "host-namespace", matchingFirst(active, "AMMIT-NS-001", "AMMIT-NS-002", "AMMIT-NS-003"), "host namespace removes workload isolation", snap.Confidence())
	}
	if hasRule(active, "AMMIT-CAP-001") || hasRule(active, "AMMIT-CAP-002") {
		add("kernel-capability", NodePrimitive, "dangerous Linux capability", matchingIDs(active, "AMMIT-CAP-001", "AMMIT-CAP-002")...)
		edge("workload", "kernel-capability", matchingFirst(active, "AMMIT-CAP-001", "AMMIT-CAP-002"), "dangerous capability permits sensitive kernel operations", snap.Confidence())
	}
	if hasRule(active, "AMMIT-MOUNT-001") || hasRule(active, "AMMIT-DEV-001") ||
		hasRule(active, "AMMIT-DEV-002") || hasRule(active, "AMMIT-DEV-003") || hasRule(active, "AMMIT-DEV-005") {
		ids := matchingIDs(active, "AMMIT-MOUNT-001", "AMMIT-DEV-001", "AMMIT-DEV-002", "AMMIT-DEV-003", "AMMIT-DEV-005")
		add("host-object", NodeExposure, "sensitive host object exposed", ids...)
		edge("workload", "host-object", matchingFirst(active, "AMMIT-MOUNT-001", "AMMIT-DEV-001", "AMMIT-DEV-002", "AMMIT-DEV-003", "AMMIT-DEV-005"), "host filesystem or device is reachable from workload", snap.Confidence())
	}
	if hasRule(active, "AMMIT-NET-001") || hasRule(active, "AMMIT-NET-002") {
		ids := matchingIDs(active, "AMMIT-NET-001", "AMMIT-NET-002")
		add("network-exposure", NodeExposure, "expanded network reachability", ids...)
		edge("workload", "network-exposure", matchingFirst(active, "AMMIT-NET-001", "AMMIT-NET-002"), "network configuration broadens externally reachable surfaces", snap.Confidence())
	}
	if hasSensitiveSocket(active) {
		ids := []string{"AMMIT-MOUNT-001"}
		add("runtime-control", NodePrimitive, "container runtime control socket", ids...)
		edge("workload", "runtime-control", "AMMIT-MOUNT-001", "a sensitive runtime socket is writable or control-capable", snap.Confidence())
	}

	hostSources := nodeIDs(nodes, "privileged", "host-process", "kernel-capability", "host-namespace", "runtime-control", "host-object")
	if len(hostSources) > 0 {
		add("host-control", NodeHost, "host-level control")
		add("host-impact", NodeImpact, "host compromise or persistent disruption")
		edges = edgeFromAny(edges, nodes, hostSources, "host-control", "observed control primitive can cross the workload boundary", snap.Confidence())
		edges = edgeFromAny(edges, nodes, []string{"host-control"}, "host-impact", "host control enables compromise and persistence", snap.Confidence())
	}
	if snap.Target.Kind == snapshot.SourceKubernetes && nodePresent(nodes, "host-control") {
		add("cluster-impact", NodeImpact, "cluster-wide compromise")
		edges = edgeFromAny(edges, nodes, []string{"host-control"}, "cluster-impact", "node control can affect other workloads and cluster credentials", snap.Confidence())
	}

	edges = deduplicateEdges(edges)
	nodes = usedNodes(nodes, edges)
	paths := enumerate(nodes, edges)
	return Graph{Nodes: nodes, Edges: edges, Paths: paths}
}

func nodeIDs(nodes []Node, candidates ...string) []string {
	out := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		if nodePresent(nodes, candidate) {
			out = append(out, candidate)
		}
	}
	return out
}

func nodePresent(nodes []Node, id string) bool {
	for _, node := range nodes {
		if node.ID == id {
			return true
		}
	}
	return false
}

func hasRule(findings map[string][]scan.Finding, ids ...string) bool {
	for _, id := range ids {
		if _, ok := findings[id]; ok {
			return true
		}
	}
	return false
}

func matchingIDs(findings map[string][]scan.Finding, ids ...string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := findings[id]; ok {
			out = append(out, id)
		}
	}
	return out
}

func matchingFirst(findings map[string][]scan.Finding, ids ...string) string {
	values := matchingIDs(findings, ids...)
	if len(values) > 0 {
		return values[0]
	}
	return ""
}

func hasSensitiveSocket(findings map[string][]scan.Finding) bool {
	for _, finding := range findings["AMMIT-MOUNT-001"] {
		value, _ := finding.Evidence["source"].(string)
		if isRuntimeSocket(value) {
			return true
		}
	}
	return false
}

func isRuntimeSocket(path string) bool {
	switch strings.TrimSpace(path) {
	case "/var/run/docker.sock", "/run/docker.sock",
		"/var/run/containerd/containerd.sock", "/run/containerd/containerd.sock",
		"/var/run/podman/podman.sock", "/run/podman/podman.sock",
		"/var/run/crio/crio.sock", "/run/crio/crio.sock",
		"/var/run/k3s/containerd/containerd.sock", "/run/k3s/containerd/containerd.sock",
		"/var/run/cri-dockerd.sock", "/run/cri-dockerd.sock":
		return true
	default:
		return false
	}
}

func edgeFromAny(edges []Edge, nodes []Node, sources []string, target, detail string, confidence snapshot.Confidence) []Edge {
	present := map[string]bool{}
	for _, node := range nodes {
		present[node.ID] = true
	}
	for _, source := range sources {
		if !present[source] {
			continue
		}
		ruleID := ""
		for _, edge := range edges {
			if edge.To == source && edge.RuleID != "" {
				ruleID = edge.RuleID
				break
			}
		}
		edges = append(edges, Edge{From: source, To: target, RuleID: ruleID, Detail: detail, Confidence: confidence})
	}
	return edges
}

func deduplicateEdges(edges []Edge) []Edge {
	sort.SliceStable(edges, func(i, j int) bool {
		if edges[i].From != edges[j].From {
			return edges[i].From < edges[j].From
		}
		return edges[i].To < edges[j].To
	})
	out := edges[:0]
	seen := map[string]bool{}
	for _, edge := range edges {
		key := edge.From + "\x00" + edge.To + "\x00" + edge.RuleID
		if !seen[key] {
			seen[key] = true
			out = append(out, edge)
		}
	}
	return out
}

func usedNodes(nodes []Node, edges []Edge) []Node {
	used := map[string]bool{"workload": true}
	for _, edge := range edges {
		used[edge.From], used[edge.To] = true, true
	}
	out := nodes[:0]
	for _, node := range nodes {
		if used[node.ID] {
			out = append(out, node)
		}
	}
	return out
}

func enumerate(nodes []Node, edges []Edge) []Path {
	byNode := make(map[string]Node, len(nodes))
	for _, node := range nodes {
		byNode[node.ID] = node
	}
	adjacency := map[string][]Edge{}
	for _, edge := range edges {
		adjacency[edge.From] = append(adjacency[edge.From], edge)
	}
	var paths []Path
	var walk func(string, []Node, []Edge)
	walk = func(current string, pathNodes []Node, pathEdges []Edge) {
		node := byNode[current]
		if node.Kind == NodeImpact && len(pathEdges) > 1 {
			paths = append(paths, finalize(pathNodes, pathEdges))
			return
		}
		if len(pathEdges) >= maxEdges {
			return
		}
		visited := map[string]bool{}
		for _, visitedNode := range pathNodes {
			visited[visitedNode.ID] = true
		}
		for _, edge := range adjacency[current] {
			if visited[edge.To] {
				continue
			}
			walk(edge.To, append(pathNodes, byNode[edge.To]), append(pathEdges, edge))
		}
	}
	walk("workload", []Node{byNode["workload"]}, nil)
	sort.SliceStable(paths, func(i, j int) bool {
		if paths[i].Severity.Rank() != paths[j].Severity.Rank() {
			return paths[i].Severity.Rank() > paths[j].Severity.Rank()
		}
		return paths[i].ID < paths[j].ID
	})
	if len(paths) > maxPaths {
		paths = paths[:maxPaths]
	}
	return paths
}

func finalize(nodes []Node, edges []Edge) Path {
	findingIDs := []string{}
	seen := map[string]bool{}
	confidence := snapshot.ConfidenceDefinitive
	severity := scan.SeverityLow
	for _, edge := range edges {
		confidence = lowerConfidence(confidence, edge.Confidence)
		if edge.RuleID != "" && !seen[edge.RuleID] {
			seen[edge.RuleID] = true
			findingIDs = append(findingIDs, edge.RuleID)
		}
	}
	for _, findingID := range findingIDs {
		if strings.HasPrefix(findingID, "AMMIT-PRIV") || strings.HasPrefix(findingID, "AMMIT-MOUNT") {
			severity = scan.SeverityCritical
			break
		}
		if severity.Rank() < scan.SeverityHigh.Rank() {
			severity = scan.SeverityHigh
		}
	}
	parts := append([]Node(nil), nodes...)
	encoded := make([]string, 0, len(parts))
	for _, node := range parts {
		encoded = append(encoded, node.ID)
	}
	sum := sha256.Sum256([]byte(strings.Join(encoded, ">")))
	impact := nodes[len(nodes)-1].Description
	return Path{
		ID: "AP-" + hex.EncodeToString(sum[:])[:12], Severity: severity, Confidence: confidence,
		Nodes: parts, Edges: append([]Edge(nil), edges...), FindingIDs: findingIDs, Impact: impact,
	}
}

func lowerConfidence(current, candidate snapshot.Confidence) snapshot.Confidence {
	rank := func(value snapshot.Confidence) int {
		switch value {
		case snapshot.ConfidenceDefinitive:
			return 4
		case snapshot.ConfidenceHigh:
			return 3
		case snapshot.ConfidenceMedium:
			return 2
		default:
			return 1
		}
	}
	if rank(candidate) < rank(current) {
		return candidate
	}
	return current
}
