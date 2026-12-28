package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SNellerz/Ammit/internal/baseline"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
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
		_, _ = w.Write([]byte(`{"Id":"` + alphaID + `","Name":"/alpha","Image":"sha256:abc","State":{"Running":true,"Status":"running"},"Config":{"Image":"example/alpha@sha256:abc","User":"1000:1000"},"HostConfig":{"CapDrop":["ALL"],"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges:true"],"PidsLimit":128,"Memory":268435456,"NanoCpus":500000000,"NetworkMode":"app"},"Mounts":[],"NetworkSettings":{"Networks":{}}}`))
	})
	mux.HandleFunc("/v1.43/containers/"+containerID+"/json", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Id":"` + containerID + `","Name":"/web","Image":"sha256:abc","AppArmorProfile":"docker-default","State":{"Running":true,"Status":"running"},"Config":{"Image":"example/web@sha256:abc","User":"1000:1000"},"HostConfig":{"CapDrop":["ALL"],"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges:true"],"PidsLimit":128,"Memory":268435456,"NanoCpus":500000000,"NetworkMode":"app","MaskedPaths":["/proc/kcore"],"ReadonlyPaths":["/proc/sys"]},"Mounts":[],"NetworkSettings":{"Networks":{}}}`))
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

func TestRunAuditMinSeverityDoesNotBypassPolicyGate(t *testing.T) {
	host := startDockerTestDaemon(t)
	path := filepath.Join(t.TempDir(), "baseline.json")
	out, err := runCapture(t, "--format", "json-compact", "--host", host, "audit", "alpha",
		"--fail-on", "MEDIUM", "--min-severity", "CRITICAL", "--save-baseline", path)
	if errorCode(err) != errPolicyFailed {
		t.Fatalf("filtered findings bypassed the audit policy gate: err=%v output=%s", err, out)
	}
	data := decodeEnvelope(t, out)["data"].(map[string]any)
	if data["verdict"] != string(scan.VerdictWeighed) || strings.Contains(out, `"status":"fail"`) {
		t.Fatalf("verdict must cover findings hidden from display: %+v", data)
	}
	saved, err := baseline.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.Findings) == 0 {
		t.Fatal("baseline must keep findings hidden from display")
	}
	// A severity filter must not make a hidden finding look fixed.
	out, err = runCapture(t, "--format", "json-compact", "--host", host, "verify-remediation", "alpha",
		"--finding", "AMMIT-SECOPT-007", "--baseline", path, "--min-severity", "CRITICAL")
	if err != nil || !strings.Contains(out, `"outcome":"not_remediated"`) {
		t.Fatalf("verify: err=%v output=%s", err, out)
	}
}

func TestRunRemediationCommandsAcceptOtherSources(t *testing.T) {
	root := writeE2EOCILayout(t)
	path := filepath.Join(t.TempDir(), "baseline.json")
	if _, err := runCapture(t, "--source", "oci", "audit", root, "--save-baseline", path); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"attack-paths", root},
		{"plan-remediation", root, "--finding", "AMMIT-USER-001"},
		{"verify-remediation", root, "--finding", "AMMIT-USER-001", "--baseline", path},
	} {
		out, err := runCapture(t, append([]string{"--format", "json-compact", "--source", "oci"}, args...)...)
		if err != nil {
			t.Errorf("%s: %v\n%s", args[0], err, out)
		}
	}
}

func TestRunRejectsIgnoredBaselineFlags(t *testing.T) {
	for _, args := range [][]string{
		{"scan", "web", "--baseline", "b.json"},
		{"attack-paths", "web", "--save-baseline", "b.json"},
		{"verify-remediation", "web", "--save-baseline", "b.json"},
		{"audit", "--save-baseline", "b.json"},
	} {
		if _, err := runCapture(t, append([]string{"--host", startDockerTestDaemon(t)}, args...)...); errorCode(err) != errInvalidFlags {
			t.Errorf("%v: err = %v, want invalid flags", args, err)
		}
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

func TestRunAuditJSONIncludesCoverageAndReusesLegacyFindings(t *testing.T) {
	host := startDockerTestDaemon(t)
	auditOut, err := runCapture(t, "--format", "json-compact", "--host", host, "audit", "web")
	if err != nil {
		t.Fatal(err)
	}
	scanOut, err := runCapture(t, "--format", "json-compact", "--host", host, "scan", "web")
	if err != nil {
		t.Fatal(err)
	}

	auditEnvelope := decodeEnvelope(t, auditOut)
	scanEnvelope := decodeEnvelope(t, scanOut)
	auditData := auditEnvelope["data"].(map[string]any)
	scanData := scanEnvelope["data"].(map[string]any)
	if auditData["target"] != "docker://"+containerID || auditData["source"] != "docker" {
		t.Fatalf("audit target metadata missing: %+v", auditData)
	}
	coverage := auditData["coverage"].(map[string]any)
	if coverage["overall"] != "complete" || coverage["confidence"] != "definitive" {
		t.Fatalf("audit coverage missing: %+v", coverage)
	}
	auditFindings := auditData["findings"].([]any)
	scanFindings := scanData["config_findings"].([]any)
	if len(auditFindings) != len(scanFindings) {
		t.Fatalf("audit has %d findings, scan has %d", len(auditFindings), len(scanFindings))
	}
}

func TestRunAuditAIIsCompactAndOmitsPasses(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--format", "ai", "--host", host, "audit", "zeta", "--no-pass")
	if err == nil {
		// A vulnerable container without --fail-on still succeeds.
	} else {
		t.Fatal(err)
	}
	var got aiReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode AI output: %v\n%s", err, out)
	}
	if got.SchemaVersion != schemaVersion || got.Command != "audit" || got.Target != "docker://"+evilID {
		t.Fatalf("incomplete AI report: %+v", got)
	}
	if got.Coverage != snapshot.CoverageComplete || got.Confidence != snapshot.ConfidenceDefinitive {
		t.Fatalf("unexpected coverage: %+v", got)
	}
	if len(got.Findings) == 0 {
		t.Fatal("AI report omitted active findings")
	}
	for _, finding := range got.Findings {
		if finding.Status == scan.StatusPass {
			t.Fatalf("AI report leaked pass finding: %+v", finding)
		}
	}
	if len(got.NextActions) == 0 {
		t.Fatal("AI report did not suggest verification")
	}
	if strings.Contains(out, `"output"`) || strings.Contains(out, `"config_findings"`) {
		t.Fatalf("AI report contains legacy envelope fields:\n%s", out)
	}
}

func TestRunAttackPathsCommand(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--format", "json-compact", "--host", host, "attack-paths", "zeta")
	if err != nil {
		t.Fatal(err)
	}
	var got attackPathReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Target != "docker://"+evilID || len(got.Graph.Paths) == 0 {
		t.Fatalf("attack paths missing: %+v", got)
	}
}

func TestAuditSaveBaselineAndDiff(t *testing.T) {
	host := startDockerTestDaemon(t)
	path := filepath.Join(t.TempDir(), "baseline.json")
	if _, err := runCapture(t, "--format", "json-compact", "--host", host, "audit", "web", "--save-baseline", path); err != nil {
		t.Fatal(err)
	}
	afterPath := filepath.Join(t.TempDir(), "after.json")
	if _, err := runCapture(t, "--format", "json-compact", "--host", host, "audit", "zeta", "--save-baseline", afterPath); err != nil {
		t.Fatal(err)
	}
	out, err := runCapture(t, "--format", "json-compact", "diff", path, afterPath)
	if err != nil {
		t.Fatal(err)
	}
	var diff baseline.Diff
	env := decodeEnvelope(t, out)
	data, _ := json.Marshal(env["data"])
	if err := json.Unmarshal(data, &diff); err != nil {
		t.Fatal(err)
	}
	if !diff.TargetChanged || len(diff.New) == 0 {
		t.Fatalf("baseline diff did not detect target changes: %+v", diff)
	}
}

func TestAuditBaselineIsAttached(t *testing.T) {
	host := startDockerTestDaemon(t)
	path := filepath.Join(t.TempDir(), "baseline.json")
	if _, err := runCapture(t, "--host", host, "audit", "web", "--save-baseline", path, "--format", "json-compact"); err != nil {
		t.Fatal(err)
	}
	out, err := runCapture(t, "--host", host, "audit", "zeta", "--baseline", path, "--format", "json-compact")
	if err != nil {
		t.Fatal(err)
	}
	data := decodeEnvelope(t, out)["data"].(map[string]any)
	if data["diff"] == nil {
		t.Fatalf("audit did not expose baseline diff: %+v", data)
	}
}

func TestRunAuditAIIncludesAttackPaths(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--format", "ai", "--host", host, "audit", "zeta", "--no-pass")
	if err != nil {
		t.Fatal(err)
	}
	var got aiReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.AttackPaths) == 0 {
		t.Fatalf("AI audit omitted attack paths: %+v", got)
	}
}

func TestRunAuditOCIWithoutDockerDaemon(t *testing.T) {
	root := writeE2EOCILayout(t)
	out, err := runCapture(t, "--format", "ai", "--source", "oci", "audit", root)
	if err != nil {
		t.Fatal(err)
	}
	var got aiReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode OCI AI report: %v\n%s", err, out)
	}
	if got.Source != snapshot.SourceOCI || got.Coverage != snapshot.CoveragePartial {
		t.Fatalf("OCI metadata missing: %+v", got)
	}
	foundRoot := false
	foundUnknown := false
	for _, finding := range got.Findings {
		if finding.ID == "AMMIT-USER-001" && finding.Status == scan.StatusFail {
			foundRoot = true
		}
		if finding.ID == "AMMIT-PRIV-001" && finding.Status == scan.StatusUnknown {
			foundUnknown = true
		}
	}
	if !foundRoot || !foundUnknown {
		t.Fatalf("OCI findings do not distinguish image facts and runtime unknowns: %+v", got.Findings)
	}
}

func TestRunAuditInfersOCIFromURI(t *testing.T) {
	root := writeE2EOCILayout(t)
	out, err := runCapture(t, "--format", "ai", "audit", "oci-layout://"+root)
	if err != nil {
		t.Fatal(err)
	}
	var got aiReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Source != snapshot.SourceOCI {
		t.Fatalf("source = %s, want oci", got.Source)
	}
}

func writeE2EOCILayout(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	blobs := filepath.Join(root, "blobs", "sha256")
	if err := os.MkdirAll(blobs, 0o755); err != nil {
		t.Fatal(err)
	}
	writeBlob := func(data []byte) string {
		sum := sha256.Sum256(data)
		encoded := hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(blobs, encoded), data, 0o644); err != nil {
			t.Fatal(err)
		}
		return "sha256:" + encoded
	}
	config := []byte(`{"created":"2026-01-01T00:00:00Z","architecture":"amd64","os":"linux","config":{"User":"0","Env":["NORMAL=yes"],"Labels":{}}}`)
	configDigest := writeBlob(config)
	manifest := []byte(fmt.Sprintf(
		`{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":%q,"size":%d},"layers":[]}`,
		configDigest, len(config)))
	manifestDigest := writeBlob(manifest)
	index := []byte(fmt.Sprintf(
		`{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"annotations":{"org.opencontainers.image.ref.name":"example/root:1"}}]}`,
		manifestDigest, len(manifest)))
	if err := os.WriteFile(filepath.Join(root, "index.json"), index, 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestRunAuditPodmanUsesExplicitSource(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--format", "json-compact", "--source", "podman", "--host", host, "audit", "web")
	if err != nil {
		t.Fatal(err)
	}
	envelope := decodeEnvelope(t, out)
	data := envelope["data"].(map[string]any)
	if data["source"] != "podman" || !strings.HasPrefix(data["target"].(string), "podman://") {
		t.Fatalf("Podman audit metadata missing: %+v", data)
	}
	provenance := data["provenance"].(map[string]any)
	if provenance["container_id"] != containerID {
		t.Fatalf("Podman audit target mismatch: %+v", provenance)
	}
}

func TestRunAuditInfersPodmanURI(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--format", "ai", "--host", host, "audit", "podman://web")
	if err != nil {
		t.Fatal(err)
	}
	var got aiReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Source != snapshot.SourcePodman || !strings.HasPrefix(got.Target, "podman://") {
		t.Fatalf("Podman URI not inferred: %+v", got)
	}
}

func TestRunAuditPodmanAllIsSorted(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--format", "json-compact", "--source", "podman", "--host", host, "audit", "--all")
	if err != nil {
		t.Fatal(err)
	}
	data := decodeEnvelope(t, out)["data"].(map[string]any)
	results := data["results"].([]any)
	names := make([]string, 0, len(results))
	for _, result := range results {
		names = append(names, result.(map[string]any)["name"].(string))
	}
	want := []string{"alpha", "web", "zeta"}
	if fmt.Sprint(names) != fmt.Sprint(want) {
		t.Fatalf("Podman order %v, want %v", names, want)
	}
}

func TestRunAuditComposeSingleAndAll(t *testing.T) {
	root := t.TempDir()
	compose := filepath.Join(root, "compose.yaml")
	composeJSON := filepath.Join(root, "config.json")
	if err := os.WriteFile(compose, []byte("services: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"name":"demo","services":{"zeta":{"image":"zeta:latest","privileged":true,"environment":{"TOKEN":"secret"}},"alpha":{"image":"alpha:1","read_only":true,"user":"1000"}}}`)
	if err := os.WriteFile(composeJSON, payload, 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	stub := filepath.Join(bin, "docker")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\ncat "+composeJSON+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	selected, err := runCapture(t, "--format", "ai", "--source", "compose", "--selector", "zeta", "audit", compose)
	if err != nil {
		t.Fatal(err)
	}
	var one aiReport
	if err := json.Unmarshal([]byte(selected), &one); err != nil {
		t.Fatal(err)
	}
	if one.Source != snapshot.SourceCompose || one.Target != "compose://"+filepath.ToSlash(compose)+"#zeta" {
		t.Fatalf("selected Compose report: %+v", one)
	}
	all, err := runCapture(t, "--format", "json-compact", "--source", "compose", "audit", compose)
	if err != nil {
		t.Fatal(err)
	}
	data := decodeEnvelope(t, all)["data"].(map[string]any)
	results := data["results"].([]any)
	if len(results) != 2 || results[0].(map[string]any)["name"] != "alpha" {
		t.Fatalf("Compose aggregate order: %+v", results)
	}
}

func TestRunAuditSARIFIsSupported(t *testing.T) {
	host := startDockerTestDaemon(t)
	out, err := runCapture(t, "--format", "sarif", "--host", host, "audit", "zeta", "--no-pass")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"ruleId":"AMMIT-PRIV-001"`) {
		t.Fatalf("audit SARIF missing privileged finding:\n%s", out)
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

func TestMCPAuditPodmanUsesExplicitSource(t *testing.T) {
	host := startDockerTestDaemon(t)
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"audit","arguments":{"target":"web","source":"podman","include_pass":false}}}`,
	}, "\n") + "\n"
	var stdout, stderr bytes.Buffer
	if err := runWithIO(context.Background(), []string{"--host", host, "mcp"}, strings.NewReader(input), &stdout, &stderr); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("unexpected MCP responses: %s", stdout.String())
	}
	var response struct {
		Result struct {
			StructuredContent auditReport `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &response); err != nil {
		t.Fatal(err)
	}
	if response.Result.StructuredContent.Source != snapshot.SourcePodman {
		t.Fatalf("MCP Podman source missing: %+v", response.Result.StructuredContent)
	}
}

func TestRunAuditContainerdWithStub(t *testing.T) {
	root := t.TempDir()
	stub := filepath.Join(root, "crictl")
	script := `#!/bin/sh
case "$*" in
  *"ps -a -o json"*) echo '{"containers":[{"id":"aaa111","metadata":{"name":"api"},"image":{"image":"example/api:1"},"imageRef":"sha256:api","state":"CONTAINER_RUNNING"}]}' ;;
  *"inspect aaa111 -o json"*) echo '{"status":{"id":"aaa111","metadata":{"name":"api"},"image":{"image":"example/api:1"},"imageRef":"sha256:api","state":"CONTAINER_RUNNING"},"info":{"runtimeSpec":{"process":{"user":{"uid":0},"env":["NORMAL=yes"]},"linux":{"readonlyRootfs":true}}}}' ;;
  *"images sha256:api -o json"*) echo '{"images":[]}' ;;
esac
`
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := runCapture(t, "--format", "ai", "--source", "containerd", "audit", "api")
	if err != nil {
		t.Fatal(err)
	}
	var got aiReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if got.Source != snapshot.SourceContainerd || !strings.HasPrefix(got.Target, "containerd://") {
		t.Fatalf("containerd AI report missing: %+v", got)
	}
}

func TestRunAuditKubernetesAllWithSelector(t *testing.T) {
	root := t.TempDir()
	stub := filepath.Join(root, "kubectl")
	pod := `{"metadata":{"name":"api-abc","namespace":"prod","uid":"pod-uid"},"spec":{"containers":[{"name":"api","image":"api:1","securityContext":{"privileged":true,"runAsUser":0}}]},"status":{"phase":"Running","containerStatuses":[{"name":"api","imageID":"containerd://sha256:api"}]}}`
	script := "#!/bin/sh\ncase \"$*\" in\n  *\"get pod \"*) echo '" + pod + "' ;;\n  *) echo '{\"items\":[" + pod + "]}' ;;\nesac\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := runCapture(t,
		"--format", "ai", "--source", "kubernetes", "--namespace", "prod",
		"--selector", "app=api", "audit", "*")
	if err != nil {
		t.Fatal(err)
	}
	var got aiAllReport
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Results) != 1 || got.Results[0].Source != snapshot.SourceKubernetes {
		t.Fatalf("Kubernetes AI report: %+v", got)
	}
}
