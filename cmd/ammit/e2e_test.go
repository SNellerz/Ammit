package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SNellerz/Ammit/internal/scan"
)

const (
	containerID = "abc1111111111111111111111111111111111111111111111111111111111111"
	evilID      = "bbb2222222222222222222222222222222222222222222222222222222222222"
	alphaID     = "ccc3333333333333333333333333333333333333333333333333333333333333"
)

func startDockerTestDaemon(t *testing.T) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "docker.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/_ping", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("API-Version", "1.43")
		_, _ = w.Write([]byte("OK"))
	})
	mux.HandleFunc("/v1.43/_ping", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("OK"))
	})
	mux.HandleFunc("/v1.43/containers/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[
			{"Id":"` + containerID + `","Names":["/web"],"Image":"sha256:abc","State":"running","Status":"Up"},
			{"Id":"` + evilID + `","Names":["/zeta"],"Image":"sha256:evil","State":"running","Status":"Up"},
			{"Id":"` + alphaID + `","Names":["/alpha"],"Image":"sha256:abc","State":"running","Status":"Up"}]`))
	})
	mux.HandleFunc("/v1.43/containers/"+evilID+"/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Id":"` + evilID + `","Name":"/zeta","Image":"sha256:evil","State":{"Running":true,"Status":"running"},"Config":{"Image":"example/evil:latest","User":"root","Env":["API_TOKEN=top-secret","NORMAL=yes"]},"HostConfig":{"Privileged":true},"Mounts":[],"NetworkSettings":{"Networks":{}}}`))
	})
	mux.HandleFunc("/v1.43/containers/"+alphaID+"/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Id":"` + alphaID + `","Name":"/alpha","Image":"sha256:abc","State":{"Running":true,"Status":"running"},"Config":{"Image":"example/alpha@sha256:abc","User":"1000"},"HostConfig":{"CapDrop":["ALL"],"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges:true"],"PidsLimit":128,"Memory":268435456},"Mounts":[],"NetworkSettings":{"Networks":{}}}`))
	})
	mux.HandleFunc("/v1.43/containers/"+containerID+"/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Id":"` + containerID + `","Name":"/web","Image":"sha256:abc","AppArmorProfile":"docker-default","State":{"Running":true,"Status":"running"},"Config":{"Image":"example/web@sha256:abc","User":"1000"},"HostConfig":{"CapDrop":["ALL"],"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges:true"],"PidsLimit":128,"Memory":268435456,"MaskedPaths":["/proc/kcore"],"ReadonlyPaths":["/proc/sys"]},"Mounts":[],"NetworkSettings":{"Networks":{}}}`))
	})
	mux.HandleFunc("/v1.43/info", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ServerVersion":"25.0","SecurityOptions":["name=apparmor","name=seccomp,profile=builtin","name=rootless","name=userns"],"CgroupVersion":"2","LiveRestoreEnabled":true,"DefaultRuntime":"runc","Runtimes":{"runc":{"path":"runc"}}}`))
	})
	mux.HandleFunc("/v1.43/images/sha256:abc/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Id":"sha256:abc","RepoDigests":["example/web@sha256:abc"],"Created":"2026-12-01T00:00:00Z","Os":"linux","Architecture":"amd64"}`))
	})
	mux.HandleFunc("/v1.43/images/sha256:evil/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Id":"sha256:evil","RepoDigests":[],"Created":"2020-01-01T00:00:00Z"}`))
	})

	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("Docker client used mutating method %s on %s", r.Method, r.URL.Path)
			http.Error(w, "read-only", http.StatusMethodNotAllowed)
			return
		}
		mux.ServeHTTP(w, r)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
		_ = os.Remove(socket)
	})
	return "unix://" + socket
}

func TestRunJSONScanAgainstDockerDaemon(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--json", "--host", host, "scan", "web")
	if err != nil {
		t.Fatal(err)
	}

	var envelope jsonEnvelope
	if err := json.Unmarshal([]byte(out), &envelope); err != nil {
		t.Fatalf("decode envelope: %v\n%s", err, out)
	}
	if !envelope.OK || envelope.Command != "scan" || envelope.Target != "web" {
		t.Fatalf("unexpected envelope: %+v", envelope)
	}
	if _, ok := envelope.Data.(map[string]any); !ok {
		// Data is decoded as json.RawMessage only by callers that know its
		// command; the production field is intentionally typed as any.
		data, err := json.Marshal(envelope.Data)
		if err != nil || len(data) == 0 {
			t.Fatalf("scan data missing: %+v (%v)", envelope.Data, err)
		}
	}
	data := envelope.Data.(map[string]any)
	if data["ruleset"] != scan.RULESET_VERSION || data["verdict"] != string(scan.VerdictWorthy) {
		t.Fatalf("scan report missing structured metadata: %+v", data)
	}
	if envelope.SchemaVersion != schemaVersion || envelope.GeneratedAt == "" {
		t.Fatalf("envelope metadata missing: %+v", envelope)
	}
	provenance := data["provenance"].(map[string]any)
	if provenance["container_id"] != containerID || provenance["api_version"] != "v1.43" ||
		provenance["ruleset_version"] != scan.RULESET_VERSION || provenance["scanned_at"] == "" {
		t.Fatalf("provenance missing: %+v", provenance)
	}
	findings, ok := data["config_findings"].([]any)
	if !ok || len(findings) == 0 {
		t.Fatalf("config findings missing: %+v", data)
	}

	var privileged map[string]any
	for _, item := range findings {
		finding := item.(map[string]any)
		if finding["id"] == "AMMIT-PRIV-001" {
			privileged = finding
			break
		}
	}

	if privileged == nil {
		t.Fatal("privileged compatibility finding missing")
	}
	if privileged["id"] != "AMMIT-PRIV-001" || privileged["status"] != "pass" ||
		privileged["severity"] != "PASS" || privileged["check"] != "Privileged mode" {
		t.Fatalf("compatibility finding fields missing: %+v", privileged)
	}
}

func TestRunScanFailOnHighReturnsPolicyFailure(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--format", "json-compact", "--host", host, "scan", "zeta", "--fail-on", "HIGH", "--no-pass")
	if err == nil || errorCode(err) != errPolicyFailed || exitCode(err) != 20 {
		t.Fatalf("expected policy failure exit 20, got err=%v output=%s", err, out)
	}
	var envelope jsonEnvelope
	if err := json.Unmarshal([]byte(out), &envelope); err != nil {
		t.Fatal(err)
	}
	data := envelope.Data.(map[string]any)
	policy := data["policy"].(map[string]any)
	if !envelope.OK || policy["failed"] != true || policy["fail_on"] != "HIGH" || envelope.Output != "" {
		t.Fatalf("unexpected policy envelope: %+v", envelope)
	}
	for _, item := range data["config_findings"].([]any) {
		if item.(map[string]any)["status"] == "pass" {
			t.Fatal("--no-pass leaked a pass result")
		}
	}
}

func TestRunMinSeverityDoesNotBypassPolicyGate(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--format", "json-compact", "--host", host, "scan", "alpha",
		"--fail-on", "MEDIUM", "--min-severity", "CRITICAL", "--no-pass")
	if err == nil || errorCode(err) != errPolicyFailed || exitCode(err) != 20 {
		t.Fatalf("filtered findings bypassed policy gate: err=%v output=%s", err, out)
	}
	var envelope jsonEnvelope
	if err := json.Unmarshal([]byte(out), &envelope); err != nil {
		t.Fatal(err)
	}
	data := envelope.Data.(map[string]any)
	policy := data["policy"].(map[string]any)
	if policy["failed"] != true {
		t.Fatalf("policy should fail against unfiltered findings: %+v", policy)
	}
	if data["verdict"] != string(scan.VerdictWeighed) {
		t.Fatalf("verdict should use unfiltered findings: %+v", data)
	}
}

func TestRunScanAppliesPolicyAndPolicyFailOn(t *testing.T) {
	host := startDockerTestDaemon(t)
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{
		"version": 1,
		"fail_on": "CRITICAL",
		"ignore": [{
			"id": "AMMIT-PRIV-001",
			"reason": "approved disposable runner",
			"expires": "2099-01-01",
			"targets": ["zeta"]
		}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCapture(t, "--json", "--host", host, "--policy", path, "scan", "zeta", "--no-pass")
	if err != nil {
		t.Fatalf("policy should suppress critical failure: %v\n%s", err, out)
	}
	env := decodeEnvelope(t, out)
	data := env["data"].(map[string]any)
	policy := data["policy"].(map[string]any)
	if policy["fail_on"] != "CRITICAL" || policy["failed"] != false {
		t.Fatalf("policy fail_on not used: %+v", policy)
	}
	found := false
	for _, item := range data["config_findings"].([]any) {
		finding := item.(map[string]any)
		if finding["id"] == "AMMIT-PRIV-001" {
			found = true
			if finding["status"] != "suppressed" ||
				finding["suppression"].(map[string]any)["reason"] != "approved disposable runner" {
				t.Fatalf("suppression metadata missing: %+v", finding)
			}
		}
	}
	if !found {
		t.Fatal("suppressed finding was removed from report")
	}
}

func TestRunSARIFOmitSuppressedFindings(t *testing.T) {
	host := startDockerTestDaemon(t)
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(`{
		"version":1,
		"ignore":[{"id":"AMMIT-PRIV-001","reason":"approved","targets":["zeta"]}]
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runCapture(t, "--format", "sarif", "--host", host, "--policy", path, "scan", "zeta", "--no-pass")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, `"ruleId":"AMMIT-PRIV-001"`) {
		t.Fatalf("suppressed finding leaked into SARIF:\n%s", out)
	}
}

func TestRunScanAllIsSortedAndAggregated(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--json", "--host", host, "scan", "--all")
	if err != nil {
		t.Fatal(err)
	}
	var envelope jsonEnvelope
	if err := json.Unmarshal([]byte(out), &envelope); err != nil {
		t.Fatal(err)
	}
	data := envelope.Data.(map[string]any)
	results := data["results"].([]any)
	names := make([]string, 0, len(results))
	for _, item := range results {
		names = append(names, item.(map[string]any)["name"].(string))
	}
	want := []string{"alpha", "web", "zeta"}
	if fmt.Sprint(names) != fmt.Sprint(want) {
		t.Fatalf("results order %v, want %v", names, want)
	}
	if data["verdict"] != string(scan.VerdictDevoured) || data["summary"].(map[string]any)["CRITICAL"].(float64) < 1 {
		t.Fatalf("aggregate not computed: %+v", data)
	}
}

func TestRunSARIFScan(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--format", "sarif", "--host", host, "scan", "web", "--no-pass")
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []json.RawMessage `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(out), &log); err != nil {
		t.Fatalf("invalid SARIF: %v\n%s", err, out)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Tool.Driver.Rules) == 0 {
		t.Fatalf("incomplete SARIF: %+v", log)
	}
}

func TestRunJSONHostAgainstDockerDaemon(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--json", "--host", host, "host")
	if err != nil {
		t.Fatal(err)
	}
	var envelope jsonEnvelope
	if err := json.Unmarshal([]byte(out), &envelope); err != nil {
		t.Fatal(err)
	}
	data := envelope.Data.(map[string]any)
	if data["server_version"] != "25.0" || data["ruleset"] != scan.RULESET_VERSION {
		t.Fatalf("host report metadata missing: %+v", data)
	}
	findings, ok := data["findings"].([]any)
	if !ok || len(findings) == 0 {
		t.Fatalf("host findings missing: %+v", data)
	}
}

func TestMCPAgainstDockerDaemonIsProtocolOnlyAndReadOnly(t *testing.T) {
	host := startDockerTestDaemon(t)
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get-config","arguments":{"target":"zeta"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"scan-container","arguments":{"target":"web","min_severity":"HIGH","include_pass":false}}}`,
	}, "\n") + "\n"
	var stdout, stderr bytes.Buffer
	err := runWithIO(context.Background(), []string{"--host", host, "mcp"}, strings.NewReader(input), &stdout, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if stderr.Len() != 0 {
		t.Fatalf("MCP diagnostics leaked: %q", stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("expected one newline-delimited response per request, got %d:\n%s", len(lines), stdout.String())
	}
	for _, line := range lines {
		var response map[string]any
		if err := json.Unmarshal([]byte(line), &response); err != nil {
			t.Fatalf("stdout was not pure JSON-RPC: %v\n%s", err, line)
		}
		if response["jsonrpc"] != "2.0" {
			t.Fatalf("invalid JSON-RPC response: %v", response)
		}
	}

	var config struct {
		Result struct {
			StructuredContent struct {
				Env []string `json:"env"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[2]), &config); err != nil {
		t.Fatal(err)
	}
	env := strings.Join(config.Result.StructuredContent.Env, "\n")
	if !strings.Contains(env, "API_TOKEN="+maskedMarker) || strings.Contains(env, "top-secret") {
		t.Fatalf("MCP config output failed to mask environment: %s", env)
	}

	var scan struct {
		Result struct {
			StructuredContent struct {
				ConfigFindings []struct {
					Severity string `json:"severity"`
				} `json:"config_findings"`
			} `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[3]), &scan); err != nil {
		t.Fatal(err)
	}
	for _, finding := range scan.Result.StructuredContent.ConfigFindings {
		if finding.Severity == "MEDIUM" || finding.Severity == "LOW" || finding.Severity == "PASS" {
			t.Fatalf("min_severity/include_pass not applied: %+v", scan.Result.StructuredContent.ConfigFindings)
		}
	}
}
