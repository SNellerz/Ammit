package mcp

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/SNellerz/Ammit/internal/baseline"
	"github.com/SNellerz/Ammit/internal/conformance"
	"github.com/SNellerz/Ammit/internal/remediation"
	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/schema"
)

type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MIMEType    string `json:"mimeType"`
}

type resourceReadParams struct {
	URI string `json:"uri"`
}

type resourceContent struct {
	URI      string `json:"uri"`
	MIMEType string `json:"mimeType"`
	Text     string `json:"text"`
}

var schemaTypes = []struct {
	name  string
	value any
}{
	{"envelope", report.Envelope{}},
	{"ls", report.LsReport{}},
	{"config", report.ConfigReport{}},
	{"net", report.NetReport{}},
	{"stats", report.StatsReport{}},
	{"recommend", report.RecommendReport{}},
	{"scan", report.ScanReport{}},
	{"scan-all", report.ScanAllReport{}},
	{"audit", report.AuditReport{}},
	{"audit-all", report.AuditAllReport{}},
	{"coverage", report.CoverageReport{}},
	{"ai", report.AIReport{}},
	{"ai-all", report.AIAllReport{}},
	{"attack-paths", report.AttackPathReport{}},
	{"baseline", baseline.Baseline{}},
	{"diff", baseline.Diff{}},
	{"remediation-plan", remediation.Plan{}},
	{"remediation-verification", remediation.VerificationReport{}},
	{"conformance", conformance.Report{}},
	{"host", report.HostReport{}},
	{"all", report.AllReport{}},
	{"rules", report.RulesReport{}},
	{"standards", report.StandardsReport{}},
}

func Resources() []Resource {
	out := make([]Resource, 0, len(schemaTypes)+len(scan.Rules()))
	for _, item := range schemaTypes {
		out = append(out, Resource{
			URI:         "ammit://schemas/v1/" + item.name + ".schema.json",
			Name:        item.name + " schema",
			Description: "Ammit JSON Schema draft 2020-12 document for " + item.name,
			MIMEType:    "application/schema+json",
		})
	}
	for _, rule := range scan.Rules() {
		out = append(out, Resource{
			URI:         "ammit://rules/" + rule.ID,
			Name:        rule.ID + " — " + rule.Title,
			Description: rule.Description,
			MIMEType:    "text/markdown",
		})
	}
	return out
}

func ReadResource(raw json.RawMessage) (any, *rpcError) {
	var params resourceReadParams
	if err := decodeParams(raw, &params); err != nil {
		return nil, invalidParams(err)
	}
	uri := strings.TrimSpace(params.URI)
	if uri == "" {
		return nil, invalidParams(fmt.Errorf("uri is required"))
	}

	if strings.HasPrefix(uri, "ammit://schemas/v1/") {
		name := strings.TrimSuffix(strings.TrimPrefix(uri, "ammit://schemas/v1/"), ".schema.json")
		for _, item := range schemaTypes {
			if item.name != name {
				continue
			}
			id := "https://snellerz.github.io/Ammit/schemas/v1/" + name + ".schema.json"
			doc, err := schema.Generate("ammit "+name+" report", id, item.value)
			if err != nil {
				return nil, &rpcError{Code: -32603, Message: "internal error", Data: err.Error()}
			}
			data, err := schema.Bytes(doc)
			if err != nil {
				return nil, &rpcError{Code: -32603, Message: "internal error", Data: err.Error()}
			}
			return map[string]any{"contents": []resourceContent{{URI: uri, MIMEType: "application/schema+json", Text: string(data)}}}, nil
		}
	}
	if strings.HasPrefix(uri, "ammit://rules/") {
		id := strings.TrimPrefix(uri, "ammit://rules/")
		rule, ok := scan.Lookup(id)
		if ok {
			return map[string]any{"contents": []resourceContent{{URI: uri, MIMEType: "text/markdown", Text: ruleMarkdown(rule)}}}, nil
		}
	}
	return nil, &rpcError{Code: -32002, Message: "resource not found", Data: uri}
}

func ruleMarkdown(rule scan.Rule) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s — %s\n\n", rule.ID, rule.Title)
	fmt.Fprintf(&b, "- **Name:** `%s`\n- **Area:** `%s`\n- **Default severity:** `%s`\n\n", rule.Name, rule.Area, rule.Severity)
	fmt.Fprintf(&b, "## What it checks\n\n%s\n\n## Why it matters\n\n%s\n\n", rule.Description, rule.Rationale)
	fmt.Fprintf(&b, "## Remediation\n\n%s\n\n", rule.Remediation.Text)
	if rule.Remediation.DockerRun != "" {
		fmt.Fprintf(&b, "**Docker:** `%s`\n\n", rule.Remediation.DockerRun)
	}
	if rule.Remediation.Compose != "" {
		fmt.Fprintf(&b, "**Compose:**\n\n```yaml\n%s\n```\n\n", rule.Remediation.Compose)
	}
	refs := append([]string(nil), rule.References...)
	sort.Strings(refs)
	b.WriteString("## References\n\n")
	for _, ref := range refs {
		fmt.Fprintf(&b, "- %s\n", ref)
	}
	return b.String()
}
