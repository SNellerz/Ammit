package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/SNellerz/Ammit/internal/scan"
)

type Tool struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations,omitempty"`
}

type toolAnnotations struct {
	ReadOnly    bool `json:"readOnlyHint"`
	Destructive bool `json:"destructiveHint"`
	Idempotent  bool `json:"idempotentHint"`
	OpenWorld   bool `json:"openWorldHint"`
}

type content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content           []content `json:"content"`
	StructuredContent any       `json:"structuredContent,omitempty"`
	IsError           bool      `json:"isError,omitempty"`
}

func tools() []Tool {
	target := objectSchema(map[string]any{"target": stringSchema("Container name or ID.")}, "target")
	scanInput := objectSchema(map[string]any{
		"target":       stringSchema("Container name or ID."),
		"min_severity": severitySchema(),
		"include_pass": map[string]any{"type": "boolean", "description": "Include passing checks.", "default": true},
	}, "target")
	allScanInput := objectSchema(map[string]any{
		"min_severity": severitySchema(),
		"include_pass": map[string]any{"type": "boolean", "description": "Include passing checks.", "default": true},
	})
	auditInput := objectSchema(map[string]any{
		"target":       stringSchema("Container name, OCI layout path, or OCI archive path."),
		"source":       map[string]any{"type": "string", "enum": []string{"docker", "podman", "oci", "compose", "containerd", "kubernetes"}, "default": "docker"},
		"selector":     stringSchema("Compose service name."),
		"endpoint":     stringSchema("CRI runtime endpoint."),
		"namespace":    stringSchema("Kubernetes namespace."),
		"context":      stringSchema("Kubernetes context."),
		"kubeconfig":   stringSchema("Kubernetes kubeconfig path."),
		"min_severity": severitySchema(),
		"include_pass": map[string]any{"type": "boolean", "description": "Include passing checks.", "default": true},
	}, "target")
	return []Tool{
		{"list", "List containers", "List all Docker containers available as scan targets.", objectSchema(nil), readOnlyAnnotations()},
		{"get-config", "Get container config", "Read a container's masked configuration. Environment secret values are never exposed.", target, readOnlyAnnotations()},
		{"scan-container", "Scan container", "Run Ammit's security rules against one container.", scanInput, readOnlyAnnotations()},
		{"scan-all", "Scan all containers", "Run Ammit's security rules against all containers in deterministic name order.", allScanInput, readOnlyAnnotations()},
		{"scan-host", "Scan Docker host", "Run Ammit's host security rules against the Docker daemon.", allScanInput, readOnlyAnnotations()},
		{"audit", "Audit target", "Run the canonical AI-ready audit with findings, coverage, confidence, and unknowns.", auditInput, readOnlyAnnotations()},
		{"coverage", "Get audit coverage", "Report which security domains and fields could be observed for a target.", auditInput, readOnlyAnnotations()},
		{"attack-paths", "Explain attack paths", "Derive bounded evidence-backed paths from an audit result.", auditInput, readOnlyAnnotations()},
		{"plan-remediation", "Plan remediation", "Produce a source-aware, non-mutating remediation plan for a finding.", remediationInput(), readOnlyAnnotations()},
		{"verify-remediation", "Verify remediation", "Re-audit a target and verify whether a finding remains active.", verificationInput(), readOnlyAnnotations()},
		{"compare-audits", "Compare audits", "Audit a target and compare it with another target/source.", compareInput(), readOnlyAnnotations()},
		{"explain-rule", "Explain security rule", "Explain an Ammit rule by stable ID or name, including remediation.", objectSchema(map[string]any{
			"id": stringSchema("Stable AMMIT-AREA-NNN rule ID or rule name."),
		}, "id"), readOnlyAnnotations()},
		{"stats", "Get container stats", "Read a one-shot CPU, memory, block I/O, and network sample.", target, readOnlyAnnotations()},
		{"recommend", "Recommend container changes", "Read configuration and performance recommendations.", target, readOnlyAnnotations()},
	}
}

func remediationInput() map[string]any {
	return objectSchema(map[string]any{
		"target": stringSchema("Audit target."), "finding_id": stringSchema("Stable finding ID."),
		"source": map[string]any{"type": "string", "enum": []string{"docker", "podman", "oci", "compose", "containerd", "kubernetes"}},
	}, "target", "finding_id")
}

func verificationInput() map[string]any {
	return objectSchema(map[string]any{
		"target": stringSchema("Audit target."), "finding_id": stringSchema("Stable finding ID."),
		"baseline_path": stringSchema("Local baseline file created by ammit audit --save-baseline."),
		"source":        map[string]any{"type": "string", "enum": []string{"docker", "podman", "oci", "compose", "containerd", "kubernetes"}},
	}, "target", "finding_id", "baseline_path")
}

func compareInput() map[string]any {
	return objectSchema(map[string]any{
		"before_target": stringSchema("Baseline/current comparison target."),
		"after_target":  stringSchema("Audited target after the change."),
		"source":        map[string]any{"type": "string", "enum": []string{"docker", "podman", "oci", "compose", "containerd", "kubernetes"}},
	}, "before_target", "after_target")
}

func readOnlyAnnotations() toolAnnotations {
	return toolAnnotations{ReadOnly: true, Destructive: false, Idempotent: true, OpenWorld: false}
}

func objectSchema(properties map[string]any, required ...string) map[string]any {
	if properties == nil {
		properties = map[string]any{}
	}
	schema := map[string]any{
		"type": "object", "properties": properties, "additionalProperties": false,
	}
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema
}

func stringSchema(description string) map[string]any {
	return map[string]any{"type": "string", "minLength": 1, "description": description}
}

func severitySchema() map[string]any {
	return map[string]any{
		"type": "string", "enum": []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"},
		"description": "Omit findings below this severity.",
	}
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

type targetArgs struct {
	Target string `json:"target"`
}

type explainArgs struct {
	ID string `json:"id"`
}

type scanArgs struct {
	Target      string `json:"target,omitempty"`
	Source      string `json:"source,omitempty"`
	Selector    string `json:"selector,omitempty"`
	Endpoint    string `json:"endpoint,omitempty"`
	Namespace   string `json:"namespace,omitempty"`
	Context     string `json:"context,omitempty"`
	Kubeconfig  string `json:"kubeconfig,omitempty"`
	MinSeverity string `json:"min_severity,omitempty"`
	IncludePass *bool  `json:"include_pass,omitempty"`
}

func (s Server) callTool(ctx context.Context, raw json.RawMessage) (toolResult, *rpcError) {
	var params callParams
	if err := decodeParams(raw, &params); err != nil {
		return toolResult{}, invalidParams(err)
	}
	if strings.TrimSpace(params.Name) == "" {
		return toolResult{}, invalidParams(fmt.Errorf("name is required"))
	}
	args := params.Arguments
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}

	name := params.Name
	// Compatibility with the Phase 7 plan's original underscore spellings.
	aliases := map[string]string{
		"list_containers": "list", "get_container_config": "get-config",
		"scan_container": "scan-container", "scan_all": "scan-all",
		"scan_host": "scan-host", "explain_rule": "explain-rule",
		"get_stats": "stats",
	}
	if canonical, ok := aliases[name]; ok {
		name = canonical
	}

	var (
		data any
		err  error
	)
	switch name {
	case "list":
		if err := requireEmpty(args); err != nil {
			return toolResult{}, invalidParams(err)
		}
		data, err = s.Backend.List(ctx)
	case "get-config":
		var a targetArgs
		if parseErr := parseArgs(args, &a, "target"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		data, err = s.Backend.Config(ctx, a.Target)
	case "scan-container":
		var a scanArgs
		if parseErr := parseArgs(args, &a, "target"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		opts, parseErr := scanOptions(a)
		if parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		data, err = s.Backend.ScanContainer(ctx, a.Target, opts)
	case "scan-all":
		var a scanArgs
		if parseErr := parseArgs(args, &a); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		opts, parseErr := scanOptions(a)
		if parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		data, err = s.Backend.ScanAll(ctx, opts)
	case "scan-host":
		var a scanArgs
		if parseErr := parseArgs(args, &a); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		opts, parseErr := scanOptions(a)
		if parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		data, err = s.Backend.ScanHost(ctx, opts)
	case "audit":
		var a scanArgs
		if parseErr := parseArgs(args, &a, "target"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		opts, parseErr := scanOptions(a)
		if parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		data, err = s.Backend.Audit(ctx, a.Target, opts)
	case "coverage":
		var a scanArgs
		if parseErr := parseArgs(args, &a, "target"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		opts, parseErr := scanOptions(a)
		if parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		data, err = s.Backend.Coverage(ctx, a.Target, opts)
	case "attack-paths":
		var a scanArgs
		if parseErr := parseArgs(args, &a, "target"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		opts, parseErr := scanOptions(a)
		if parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		data, err = s.Backend.AttackPaths(ctx, a.Target, opts)
	case "plan-remediation":
		var a struct {
			Target    string `json:"target"`
			FindingID string `json:"finding_id"`
			Source    string `json:"source"`
		}
		if parseErr := parseArgs(args, &a, "target", "finding_id"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		opts := ScanOptions{IncludePass: true, Source: a.Source}
		data, err = s.Backend.PlanRemediation(ctx, a.Target, a.FindingID, opts)
	case "verify-remediation":
		var a struct {
			Target       string `json:"target"`
			FindingID    string `json:"finding_id"`
			BaselinePath string `json:"baseline_path"`
			Source       string `json:"source"`
		}
		if parseErr := parseArgs(args, &a, "target", "finding_id", "baseline_path"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		opts := ScanOptions{IncludePass: true, Source: a.Source}
		data, err = s.Backend.VerifyRemediation(ctx, a.Target, a.FindingID, a.BaselinePath, opts)
	case "compare-audits":
		var a struct {
			BeforeTarget string `json:"before_target"`
			AfterTarget  string `json:"after_target"`
			Source       string `json:"source"`
		}
		if parseErr := parseArgs(args, &a, "before_target", "after_target"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		opts := ScanOptions{IncludePass: true, Source: a.Source}
		data, err = s.Backend.CompareAudits(ctx, a.BeforeTarget, a.AfterTarget, opts)
	case "explain-rule":
		var a explainArgs
		if parseErr := parseArgs(args, &a, "id"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		data, err = s.Backend.ExplainRule(ctx, a.ID)
	case "stats":
		var a targetArgs
		if parseErr := parseArgs(args, &a, "target"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		data, err = s.Backend.Stats(ctx, a.Target)
	case "recommend":
		var a targetArgs
		if parseErr := parseArgs(args, &a, "target"); parseErr != nil {
			return toolResult{}, invalidParams(parseErr)
		}
		data, err = s.Backend.Recommend(ctx, a.Target)
	default:
		return toolResult{}, invalidParams(fmt.Errorf("unknown tool %q", params.Name))
	}
	if err != nil {
		return toolResult{
			Content: []content{{Type: "text", Text: err.Error()}},
			IsError: true,
		}, nil
	}
	encoded, err := json.Marshal(data)
	if err != nil {
		return toolResult{
			Content: []content{{Type: "text", Text: "failed to encode tool result: " + err.Error()}},
			IsError: true,
		}, nil
	}
	return toolResult{
		Content:           []content{{Type: "text", Text: string(encoded)}},
		StructuredContent: data,
	}, nil
}

func decodeParams(raw json.RawMessage, dst any) error {
	if len(raw) == 0 {
		return fmt.Errorf("params is required")
	}
	return decodeStrict(raw, dst)
}

func parseArgs(raw json.RawMessage, dst any, required ...string) error {
	if err := decodeStrict(raw, dst); err != nil {
		return err
	}
	for _, name := range required {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return err
		}
		value := strings.TrimSpace(string(object[name]))
		if value == "" || value == "null" || value == `""` {
			return fmt.Errorf("%s is required", name)
		}
	}
	return nil
}

func requireEmpty(raw json.RawMessage) error {
	var object map[string]json.RawMessage
	if err := decodeStrict(raw, &object); err != nil {
		return err
	}
	if len(object) != 0 {
		return fmt.Errorf("list does not accept arguments")
	}
	return nil
}

func scanOptions(args scanArgs) (ScanOptions, error) {
	severity := strings.ToUpper(strings.TrimSpace(args.MinSeverity))
	if severity != "" {
		normalized := scan.NormalizeSeverity(severity)
		if normalized.Rank() == 0 || normalized == scan.SeverityInfo && severity != string(scan.SeverityInfo) {
			return ScanOptions{}, fmt.Errorf("min_severity must be CRITICAL, HIGH, MEDIUM, LOW, or INFO")
		}
		severity = string(normalized)
	}
	includePass := true
	if args.IncludePass != nil {
		includePass = *args.IncludePass
	}
	source := strings.ToLower(strings.TrimSpace(args.Source))
	if source == "" {
		source = "docker"
	}
	if source != "docker" && source != "podman" && source != "oci" && source != "compose" && source != "containerd" && source != "kubernetes" {
		return ScanOptions{}, fmt.Errorf("source must be docker, podman, oci, compose, containerd, or kubernetes")
	}
	return ScanOptions{
		MinSeverity: severity, IncludePass: includePass, Source: source,
		Selector: strings.TrimSpace(args.Selector), Endpoint: strings.TrimSpace(args.Endpoint),
		Namespace: strings.TrimSpace(args.Namespace), Context: strings.TrimSpace(args.Context),
		Kubeconfig: strings.TrimSpace(args.Kubeconfig),
	}, nil
}

func invalidParams(err error) *rpcError {
	return &rpcError{Code: -32602, Message: "invalid params", Data: err.Error()}
}
