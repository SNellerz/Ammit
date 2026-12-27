package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type stubBackend struct {
	toolErrors map[string]bool
}

func (b stubBackend) call(name string) (any, error) {
	if b.toolErrors[name] {
		return nil, errors.New(name + " failed")
	}
	return map[string]any{"tool": name}, nil
}

func (b stubBackend) List(context.Context) (any, error)           { return b.call("list") }
func (b stubBackend) Config(context.Context, string) (any, error) { return b.call("get-config") }
func (b stubBackend) ScanContainer(context.Context, string, ScanOptions) (any, error) {
	return b.call("scan-container")
}
func (b stubBackend) ScanAll(context.Context, ScanOptions) (any, error)  { return b.call("scan-all") }
func (b stubBackend) ScanHost(context.Context, ScanOptions) (any, error) { return b.call("scan-host") }
func (b stubBackend) Audit(context.Context, string, ScanOptions) (any, error) {
	return b.call("audit")
}
func (b stubBackend) Coverage(context.Context, string, ScanOptions) (any, error) {
	return b.call("coverage")
}
func (b stubBackend) AttackPaths(context.Context, string, ScanOptions) (any, error) {
	return b.call("attack-paths")
}
func (b stubBackend) PlanRemediation(context.Context, string, string, ScanOptions) (any, error) {
	return b.call("plan-remediation")
}
func (b stubBackend) VerifyRemediation(context.Context, string, string, string, ScanOptions) (any, error) {
	return b.call("verify-remediation")
}
func (b stubBackend) CompareAudits(context.Context, string, string, ScanOptions) (any, error) {
	return b.call("compare-audits")
}
func (b stubBackend) ExplainRule(context.Context, string) (any, error) { return b.call("explain-rule") }
func (b stubBackend) Stats(context.Context, string) (any, error)       { return b.call("stats") }
func (b stubBackend) Recommend(context.Context, string) (any, error)   { return b.call("recommend") }

func TestServeProtocolRoundTrip(t *testing.T) {
	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}`,
		`{"jsonrpc":"2.0","id":"ping","method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"resources/list"}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"ammit://schemas/v1/scan.schema.json"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"resources/read","params":{"uri":"ammit://rules/AMMIT-PRIV-001"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get-config","arguments":{"target":"web"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"scan-container","arguments":{"target":"web","min_severity":"HIGH","include_pass":false}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"list_containers","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"audit","arguments":{"target":"web","include_pass":false}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"coverage","arguments":{"target":"web"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"initialize","params":{"protocolVersion":"2099-01-01","capabilities":{},"clientInfo":{"name":"future","version":"1"}}}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	err := Serve(context.Background(), strings.NewReader(requests), &stdout, &stderr, Server{
		Name: "ammit-test", Version: "1.2.3", Backend: stubBackend{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("protocol emitted diagnostics: %q", stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 12 {
		t.Fatalf("got %d responses for 12 requests (one notification):\n%s", len(lines), stdout.String())
	}

	var init struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
			Capabilities    struct {
				Tools     map[string]any `json:"tools"`
				Resources map[string]any `json:"resources"`
			} `json:"capabilities"`
		} `json:"result"`
	}
	decodeLine(t, lines[0], &init)
	if init.Result.ProtocolVersion != ProtocolVersion || init.Result.Capabilities.Tools == nil || init.Result.Capabilities.Resources == nil {
		t.Fatalf("invalid initialize response: %+v", init.Result)
	}

	var list struct {
		Result struct {
			Tools []Tool `json:"tools"`
		} `json:"result"`
	}
	decodeLine(t, lines[2], &list)
	if len(list.Result.Tools) != 14 {
		t.Fatalf("tool count = %d", len(list.Result.Tools))
	}
	names := make(map[string]bool)
	for _, tool := range list.Result.Tools {
		names[tool.Name] = true
		if !tool.Annotations.ReadOnly || tool.Annotations.Destructive {
			t.Fatalf("tool is not explicitly read-only: %+v", tool)
		}
		if tool.InputSchema["additionalProperties"] != false {
			t.Fatalf("tool schema is not closed: %+v", tool)
		}
	}
	for _, name := range []string{"list", "get-config", "scan-container", "scan-all", "scan-host", "audit", "coverage", "attack-paths", "plan-remediation", "verify-remediation", "compare-audits", "explain-rule", "stats", "recommend"} {
		if !names[name] {
			t.Errorf("missing tool %q", name)
		}
	}

	var resourceList struct {
		Result struct {
			Resources []Resource `json:"resources"`
		} `json:"result"`
	}
	decodeLine(t, lines[3], &resourceList)
	if len(resourceList.Result.Resources) < len(schemaTypes)+40 {
		t.Fatalf("resources missing schemas or rule docs: %d", len(resourceList.Result.Resources))
	}

	var schemaRead map[string]any
	decodeLine(t, lines[4], &schemaRead)
	contents := schemaRead["result"].(map[string]any)["contents"].([]any)
	schemaText := contents[0].(map[string]any)["text"].(string)
	if !strings.Contains(schemaText, `"$schema"`) || !strings.Contains(schemaText, `"config_summary"`) {
		t.Fatalf("scan schema resource incomplete: %s", schemaText)
	}

	var ruleRead map[string]any
	decodeLine(t, lines[5], &ruleRead)
	ruleText := ruleRead["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(ruleText, "AMMIT-PRIV-001") || !strings.Contains(ruleText, "## Remediation") {
		t.Fatalf("rule resource incomplete: %s", ruleText)
	}

	for _, i := range []int{6, 7, 8, 9, 10} {
		var call struct {
			Result toolResult `json:"result"`
		}
		decodeLine(t, lines[i], &call)
		if call.Result.IsError || len(call.Result.Content) != 1 || call.Result.StructuredContent == nil {
			t.Fatalf("tool response %d invalid: %+v", i, call.Result)
		}
	}
	var negotiated struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	decodeLine(t, lines[11], &negotiated)
	if negotiated.Result.ProtocolVersion != ProtocolVersion {
		t.Fatalf("unsupported protocol negotiated %q", negotiated.Result.ProtocolVersion)
	}
}

func TestServeAcceptsExtraProtocolFieldsButNotExtraArguments(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"c","title":"C","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"stats","arguments":{"target":"web"},"_meta":{"progressToken":1}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"audit","arguments":{"target":"web","kubeconfig":"/tmp/x"}}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	if err := Serve(context.Background(), strings.NewReader(input), &out, &bytes.Buffer{}, Server{Backend: stubBackend{}}); err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var res struct {
			Error *rpcError `json:"error"`
		}
		decodeLine(t, line, &res)
		if rejected := i == 2; (res.Error != nil) != rejected {
			t.Errorf("response %d: %s", i+1, line)
		}
	}
}

func TestServeErrorsAreStructured(t *testing.T) {
	input := strings.Join([]string{
		`not-json`,
		`{"jsonrpc":"2.0","id":1,"method":"nope"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get-config","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan-all","arguments":{"min_severity":"URGENT"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"stats","arguments":{"target":"web"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"ammit://unknown"}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	err := Serve(context.Background(), strings.NewReader(input), &out, &bytes.Buffer{}, Server{
		Backend: stubBackend{toolErrors: map[string]bool{"stats": true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("response count = %d", len(lines))
	}
	var parse struct {
		Error rpcError `json:"error"`
	}
	decodeLine(t, lines[0], &parse)
	if parse.Error.Code != -32700 {
		t.Fatalf("parse code = %d", parse.Error.Code)
	}
	for i, code := range map[int]int{1: -32601, 2: -32602, 3: -32602, 5: -32002} {
		var res struct {
			Error rpcError `json:"error"`
		}
		decodeLine(t, lines[i], &res)
		if res.Error.Code != code {
			t.Errorf("response %d code=%d, want %d", i, res.Error.Code, code)
		}
	}
	var tool struct {
		Result toolResult `json:"result"`
		Error  *rpcError  `json:"error"`
	}
	decodeLine(t, lines[4], &tool)
	if tool.Error != nil || !tool.Result.IsError || !strings.Contains(tool.Result.Content[0].Text, "stats failed") {
		t.Fatalf("tool error was not an MCP isError result: %+v", tool)
	}
}

func decodeLine(t *testing.T, line string, value any) {
	t.Helper()
	if err := json.Unmarshal([]byte(line), value); err != nil {
		t.Fatalf("decode response %s: %v", line, err)
	}
}
