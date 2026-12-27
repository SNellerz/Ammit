package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/SNellerz/Ammit/internal/scan"
)

func runCapture(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	err := run(context.Background(), args, &buf)
	return buf.String(), err
}

func decodeEnvelope(t *testing.T, out string) map[string]any {
	t.Helper()
	var env map[string]any
	if err := json.Unmarshal([]byte(out), &env); err != nil {
		t.Fatalf("invalid json output: %v\n%s", err, out)
	}
	return env
}

func TestRunReturnsErrorOnInvalidFlag(t *testing.T) {
	_, err := runCapture(t, "--definitely-invalid-flag")
	if err == nil {
		t.Fatal("expected parse error, got nil")
	}
	if got := errorCode(err); got != errInvalidFlags {
		t.Fatalf("error code = %q, want %q", got, errInvalidFlags)
	}
}

func TestSARIFRejectedForUnsupportedCommands(t *testing.T) {
	for _, args := range [][]string{
		{"--format", "sarif", "ls"},
		{"--format", "sarif", "help"},
		{"--format", "sarif", "--version"},
		{"--format", "sarif"},
	} {
		_, err := runCapture(t, args...)
		if err == nil || errorCode(err) != errInvalidFlags {
			t.Fatalf("%v: expected invalid SARIF command, got %v", args, err)
		}
	}
}

func TestRunInvalidFlagReturnsMachineCode(t *testing.T) {
	_, err := runCapture(t, "--json", "--definitely-invalid-flag")
	if err == nil {
		t.Fatal("expected parse error, got nil")
	}
	if got := errorCode(err); got != errInvalidFlags {
		t.Fatalf("error code = %q, want %q", got, errInvalidFlags)
	}
	if !cliJSON {
		t.Fatal("expected cliJSON to be set so main emits a JSON error envelope")
	}
}

func TestHelpFlagIsNotAnError(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}, {}} {
		out, err := runCapture(t, args...)
		if err != nil {
			t.Fatalf("%v: expected nil error, got %v", args, err)
		}
		if !strings.Contains(out, "USAGE:") {
			t.Fatalf("%v: expected usage text, got %q", args, out)
		}
	}
}

func TestHelpFlagJSON(t *testing.T) {
	out, err := runCapture(t, "--json", "--help")
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	env := decodeEnvelope(t, out)
	if env["command"] != "help" || env["ok"] != true {
		t.Fatalf("unexpected envelope: %v", env)
	}
	if strings.Count(out, "USAGE:") != 2 { // once in output, once in data.usage
		t.Fatalf("expected usage only inside the JSON envelope, got:\n%s", out)
	}
	data := env["data"].(map[string]any)
	for _, key := range []string{"commands", "flags", "exit_codes"} {
		items, ok := data[key].([]any)
		if !ok || len(items) == 0 {
			t.Fatalf("structured help missing %s: %#v", key, data)
		}
	}
}

func TestRulesCatalogueIsSortedAndComplete(t *testing.T) {
	out, err := runCapture(t, "--format", "json-compact", "rules")
	if err != nil {
		t.Fatal(err)
	}
	env := decodeEnvelope(t, out)
	data := env["data"].(map[string]any)
	rows := data["rules"].([]any)
	if len(rows) < 40 {
		t.Fatalf("rule catalogue unexpectedly small: %d", len(rows))
	}
	previous := ""
	for _, raw := range rows {
		row := raw.(map[string]any)
		id := row["id"].(string)
		if id < previous {
			t.Fatalf("catalogue not sorted at %s after %s", id, previous)
		}
		previous = id
		for _, key := range []string{"name", "title", "area", "severity", "description", "rationale", "references", "remediation"} {
			if row[key] == nil {
				t.Fatalf("%s missing %s", id, key)
			}
		}
	}
	text, err := runCapture(t, "rules")
	if err != nil {
		t.Fatal(err)
	}
	positions := make([]int, len(rows))
	for i, raw := range rows {
		positions[i] = strings.Index(text, raw.(map[string]any)["id"].(string))
		if positions[i] < 0 || i > 0 && positions[i] < positions[i-1] {
			t.Fatalf("text catalogue is not sorted at index %d", i)
		}
	}
}

func TestExplainRuleByIDAndName(t *testing.T) {
	byID, err := runCapture(t, "--format", "json-compact", "explain", "ammit-priv-001")
	if err != nil {
		t.Fatal(err)
	}
	byName, err := runCapture(t, "--format", "json-compact", "explain", "privileged_mode")
	if err != nil {
		t.Fatal(err)
	}
	dataID := decodeEnvelope(t, byID)["data"].(map[string]any)
	dataName := decodeEnvelope(t, byName)["data"].(map[string]any)
	if dataID["id"] != "AMMIT-PRIV-001" || dataName["id"] != dataID["id"] {
		t.Fatalf("explain lookup mismatch: %v / %v", dataID, dataName)
	}
	for _, key := range []string{"description", "rationale", "references", "remediation", "severity"} {
		if dataID[key] == nil {
			t.Fatalf("explain missing %s: %v", key, dataID)
		}
	}
	_, err = runCapture(t, "explain")
	if err == nil || errorCode(err) != errTargetRequired {
		t.Fatalf("missing explain target: %v", err)
	}
}

func TestImageMaxAgeAcceptsDaySuffix(t *testing.T) {
	out, err := runCapture(t, "--image-max-age", "90d", "--help")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "ammit host") {
		t.Fatalf("help missing host command: %s", out)
	}
}

func TestUnknownCommand(t *testing.T) {
	_, err := runCapture(t, "devour")
	if got := errorCode(err); got != errUnknownCommand {
		t.Fatalf("error code = %q, want %q", got, errUnknownCommand)
	}
}

func TestWatchOnlySupportedForStats(t *testing.T) {
	_, err := runCapture(t, "--watch", "ls")
	if got := errorCode(err); got != errInvalidFlags {
		t.Fatalf("error code = %q, want %q", got, errInvalidFlags)
	}
}

func TestWatchCannotBeCombinedWithJSON(t *testing.T) {
	_, err := runCapture(t, "--watch", "--json", "stats", "abc")
	if got := errorCode(err); got != errInvalidFlags {
		t.Fatalf("error code = %q, want %q", got, errInvalidFlags)
	}
}

func TestRejectsUnknownFormatAndSeverity(t *testing.T) {
	for _, args := range [][]string{
		{"--format", "xml", "help"},
		{"--fail-on", "URGENT", "help"},
		{"--min-severity", "PASS", "help"},
		{"--format", "ai", "help"},
		{"--format", "ai", "rules"},
	} {
		_, err := runCapture(t, args...)
		if err == nil || errorCode(err) != errInvalidFlags {
			t.Errorf("%v: got %v", args, err)
		}
	}
}

func TestJSONCompactOmitsRenderedOutput(t *testing.T) {
	out, err := runCapture(t, "--format", "json-compact", "--help")
	if err != nil {
		t.Fatal(err)
	}

	env := decodeEnvelope(t, out)
	if _, ok := env["output"]; ok {
		t.Fatalf("json-compact must omit output: %v", env)
	}
	if env["schema_version"] != schemaVersion || env["generated_at"] == "" {
		t.Fatalf("envelope metadata missing: %v", env)
	}
}

func TestConformanceCommandStrict(t *testing.T) {
	out, err := runCapture(t, "conformance", "--strict")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `"failed": 0`) {
		t.Fatalf("conformance failures: %s", out)
	}
}

func TestParseArgsAllowsFlagsAfterCommand(t *testing.T) {
	cases := []struct {
		args     []string
		wantPos  []string
		wantCVE  bool
		wantHost string
		wantDur  time.Duration
	}{
		{[]string{"scan", "--cve", "nginx"}, []string{"scan", "nginx"}, true, "", 2 * time.Second},
		{[]string{"scan", "nginx", "--cve"}, []string{"scan", "nginx"}, true, "", 2 * time.Second},
		{[]string{"--cve", "scan", "nginx"}, []string{"scan", "nginx"}, true, "", 2 * time.Second},
		{[]string{"stats", "api", "--watch-interval", "1s", "-H", "tcp://x:1"}, []string{"stats", "api"}, false, "tcp://x:1", time.Second},
		{[]string{"config", "--", "-weird-name"}, []string{"config", "-weird-name"}, false, "", 2 * time.Second},
	}
	for _, tc := range cases {
		fs := flag.NewFlagSet("t", flag.ContinueOnError)
		var cve bool
		var host string
		dur := 2 * time.Second
		fs.BoolVar(&cve, "cve", false, "")
		fs.StringVar(&host, "H", "", "")
		fs.DurationVar(&dur, "watch-interval", dur, "")
		pos, err := parseArgs(fs, tc.args)
		if err != nil {
			t.Fatalf("%v: unexpected error %v", tc.args, err)
		}
		if !reflect.DeepEqual(pos, tc.wantPos) {
			t.Errorf("%v: positionals = %v, want %v", tc.args, pos, tc.wantPos)
		}
		if cve != tc.wantCVE || host != tc.wantHost || dur != tc.wantDur {
			t.Errorf("%v: cve=%v host=%q dur=%v", tc.args, cve, host, dur)
		}
	}
}

func TestFlagsAfterTargetAreNotTreatedAsTarget(t *testing.T) {
	// Must fail on Docker connectivity (or succeed), never with "no container matching --cve".
	t.Setenv("DOCKER_HOST", "unix:///nonexistent/ammit-test.sock")
	_, err := runCapture(t, "scan", "--cve", "nginx-prod")
	if err == nil {
		return
	}
	if strings.Contains(err.Error(), `"--cve"`) {
		t.Fatalf("flag was consumed as target: %v", err)
	}
	if got := errorCode(err); got != errDockerConnect {
		t.Fatalf("error code = %q, want %q (%v)", got, errDockerConnect, err)
	}
}

func TestTrivyFlagsAcceptedByCLI(t *testing.T) {
	out, err := runCapture(t,
		"--trivy-scanners", "vuln,secret,misconfig",
		"--trivy-timeout", "2m",
		"--trivy-offline",
		"--trivy-severity", "HIGH,CRITICAL",
		"help",
	)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "--trivy-scanners") {
		t.Fatalf("help omits Trivy flags: %s", out)
	}
}

func TestTrivyFlagsRejectInvalidValues(t *testing.T) {
	for _, args := range [][]string{
		{"--trivy-scanners", "vuln,license", "ls"},
		{"--trivy-severity", "URGENT", "ls"},
		{"--trivy-timeout", "0s", "ls"},
	} {
		_, err := runCapture(t, args...)
		if err == nil || errorCode(err) != errInvalidFlags {
			t.Errorf("%v: got %v", args, err)
		}
	}
}

func TestJSONVersionIncludesData(t *testing.T) {
	out, err := runCapture(t, "--json", "--version")
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	env := decodeEnvelope(t, out)
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("expected data object, got %T", env["data"])
	}
	if got, _ := data["name"].(string); got != "ammit" {
		t.Fatalf("expected name=ammit, got %q", got)
	}
	if got, _ := data["version"].(string); got != version {
		t.Fatalf("expected version=%q, got %q", version, got)
	}
	for _, key := range []string{"commit", "build_date", "go_version", "ruleset_version", "schema_version"} {
		if got, _ := data[key].(string); got == "" {
			t.Fatalf("expected %s build metadata, got %#v", key, data[key])
		}
	}
}

func TestVersionCommandIncludesJSONBuildMetadata(t *testing.T) {
	out, err := runCapture(t, "version", "--format", "json-compact")
	if err != nil {
		t.Fatalf("run failed: %v", err)
	}
	env := decodeEnvelope(t, out)
	data, ok := env["data"].(map[string]any)
	if !ok {
		t.Fatalf("expected data object, got %T", env["data"])
	}
	if got := data["schema_version"]; got != schemaVersion {
		t.Fatalf("schema_version = %q, want %q", got, schemaVersion)
	}
	if got := data["ruleset_version"]; got != scan.RULESET_VERSION {
		t.Fatalf("ruleset_version = %q, want %q", got, scan.RULESET_VERSION)
	}
}

func TestWantsJSON(t *testing.T) {
	cases := map[string]bool{
		"--json":                true,
		"-json":                 true,
		"--json=true":           true,
		"json":                  false,
		"--jsonish":             false,
		"--no-color":            false,
		"-- --json":             false,
		"ls --json":             true,
		"--host --json ls":      true,
		"--format json ls":      true,
		"--format=json-compact": true,
	}
	for in, want := range cases {
		if got := wantsJSON(strings.Fields(in)); got != want {
			t.Errorf("wantsJSON(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestEmitReportSingleExecution(t *testing.T) {
	calls := 0
	var buf bytes.Buffer
	data := map[string]int{"x": 1}
	err := emitReport(&buf, formatJSON, "cmd", "tgt", func() error {
		calls++
		renderWatchTick(time.Unix(0, 0).UTC())
		return nil
	}, data)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("render called %d times, want 1", calls)
	}
	env := decodeEnvelope(t, buf.String())
	if !strings.Contains(env["output"].(string), "updated 1970-01-01") {
		t.Fatalf("captured output missing: %v", env["output"])
	}
	if env["data"].(map[string]any)["x"] != float64(1) {
		t.Fatalf("data not propagated: %v", env["data"])
	}
}

func TestStatsReportJSONShape(t *testing.T) {
	stopped := statsReport{Name: "x", Reason: "nope"}
	b, _ := json.Marshal(stopped)
	if strings.Contains(string(b), "cpu_percent") {
		t.Fatalf("stopped container must not include metrics: %s", b)
	}
	running := statsReport{Name: "x", Running: true, StatsMetrics: &statsMetrics{CPUPercent: 1.5}}
	b, _ = json.Marshal(running)
	if !strings.Contains(string(b), `"cpu_percent":1.5`) || strings.Contains(string(b), "StatsMetrics") {
		t.Fatalf("metrics must be inlined: %s", b)
	}
}

func TestScanReportEmptyCVEListIsArrayNotOmitted(t *testing.T) {
	empty := []findingRow{}
	rep := scanReport{CVEEnabled: true, CVEStatus: "ok", CVEFindings: &empty}
	b, _ := json.Marshal(rep)
	if !strings.Contains(string(b), `"cve_findings":[]`) {
		t.Fatalf("expected empty array, got %s", b)
	}
	if !strings.Contains(string(b), `"cve_summary"`) {
		// collectScan always sets both pointers together; verify the shape holds.
		summary := map[string]int{}
		rep.CVESummary = &summary
		b, _ = json.Marshal(rep)
		if !strings.Contains(string(b), `"cve_summary":{}`) {
			t.Fatalf("expected empty summary object, got %s", b)
		}
	}
	b, _ = json.Marshal(scanReport{})
	if strings.Contains(string(b), "cve_findings") || strings.Contains(string(b), "cve_summary") {
		t.Fatalf("expected cve_* omitted when disabled, got %s", b)
	}
}

func TestCancelledContextIsNotReportedAsSuccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	// Ping fails or ctx is observed; either way the result must not be a success envelope.
	var buf bytes.Buffer
	err := run(ctx, []string{"--json", "ls"}, &buf)
	if err == nil {
		t.Fatalf("expected an error for a cancelled context, got success:\n%s", buf.String())
	}
	if strings.Contains(buf.String(), `"ok":true`) {
		t.Fatalf("cancelled run must not emit ok=true envelope: %s", buf.String())
	}
}

func TestMaskSecretDefaultHeuristic(t *testing.T) {
	t.Setenv("AMMIT_MASK_ENV", "")
	t.Setenv("AMMIT_ENV_MASK", "")
	t.Setenv("AMMIT_ENV_UNMASK", "")

	if masked := maskSecret("API_TOKEN=abc123"); masked != "API_TOKEN="+maskedMarker {
		t.Fatalf("expected token to be masked, got %q", masked)
	}
	if clear := maskSecret("LOG_LEVEL=debug"); clear != "LOG_LEVEL=debug" {
		t.Fatalf("expected non-secret env unchanged, got %q", clear)
	}
}

func TestMaskSecretStrictModeWithAllowlist(t *testing.T) {
	t.Setenv("AMMIT_MASK_ENV", "strict")
	t.Setenv("AMMIT_ENV_MASK", "")
	t.Setenv("AMMIT_ENV_UNMASK", "LOG_LEVEL, FEATURE_FLAG")

	if masked := maskSecret("DB_HOST=localhost"); !strings.Contains(masked, maskedMarker) {
		t.Fatalf("expected strict mode masking, got %q", masked)
	}
	if unmasked := maskSecret("LOG_LEVEL=debug"); unmasked != "LOG_LEVEL=debug" {
		t.Fatalf("expected allowlisted key to remain visible, got %q", unmasked)
	}
}

func TestMaskSecretExplicitMaskList(t *testing.T) {
	t.Setenv("AMMIT_MASK_ENV", "")
	t.Setenv("AMMIT_ENV_MASK", "SAFE_VALUE")
	t.Setenv("AMMIT_ENV_UNMASK", "")

	if masked := maskSecret("SAFE_VALUE=123"); !strings.Contains(masked, maskedMarker) {
		t.Fatalf("expected explicit mask list to apply, got %q", masked)
	}
}

func TestMaskSecretLegacyEnvFallback(t *testing.T) {
	t.Setenv("AMMIT_MASK_ENV", "")
	t.Setenv("AMMIT_ENV_MASK", "")
	t.Setenv("AMMIT_ENV_UNMASK", "")
	t.Setenv("CDEBUG_ENV_MASK", "LEGACY_SECRET")

	if masked := maskSecret("LEGACY_SECRET=1"); !strings.Contains(masked, maskedMarker) {
		t.Fatalf("expected legacy env fallback to mask key, got %q", masked)
	}
}
