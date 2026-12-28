package scan

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/standards"
)

var updateGoldens = flag.Bool("update", false, "update golden JSON files")

func TestRuleRegistryIsComplete(t *testing.T) {
	seenIDs := map[string]bool{}
	seenNames := map[string]bool{}
	for _, rule := range Rules() {
		if seenIDs[rule.ID] {
			t.Errorf("duplicate rule ID %q", rule.ID)
		}
		seenIDs[rule.ID] = true
		if seenNames[rule.Name] {
			t.Errorf("duplicate rule name %q", rule.Name)
		}
		seenNames[rule.Name] = true
		if rule.ID == "" || rule.Title == "" || rule.Rationale == "" ||
			rule.Remediation.Text == "" || len(rule.References) == 0 || rule.Evaluate == nil {
			t.Errorf("incomplete rule: %+v", rule)
		}
	}
}

func TestApplicableRulesDeclareInputs(t *testing.T) {
	for _, rule := range Rules() {
		if len(rule.Inputs) == 0 {
			t.Errorf("rule %s declares no input requirements", rule.ID)
		}

		for _, input := range rule.Inputs {
			if strings.TrimSpace(input.Field) == "" {
				t.Errorf("rule %s declares an empty input", rule.ID)
			}
		}
	}
}

func TestEveryRuleMapsToNIST(t *testing.T) {
	for _, rule := range Rules() {
		found := map[string]bool{}
		for _, mapping := range rule.Standards {
			found[mapping.Standard] = true
		}
		if !found["NIST CSF"] || !found["NIST SP 800-53"] {
			t.Errorf("%s has no NIST CSF or SP 800-53 mapping", rule.ID)
		}
	}
}

// A citation in a rule and its standards mapping must name the same item.
func TestCISReferencesMatchMappings(t *testing.T) {
	const prefix = "CIS Docker Benchmark"
	for _, rule := range Rules() {
		mapped := map[string]bool{}
		for _, mapping := range rule.Standards {
			if mapping.Standard == prefix {
				mapped[prefix+" "+mapping.Version+", "+mapping.Control] = true
			}
		}
		for _, reference := range rule.References {
			if strings.HasPrefix(reference, prefix) && !mapped[reference] {
				t.Errorf("%s cites %q, which is not among its mappings", rule.ID, reference)
			}
		}
	}
}

func TestRuleStandardsMappingsAreValid(t *testing.T) {
	for _, rule := range Rules() {
		if err := standards.Validate(rule.Standards); err != nil {
			t.Errorf("%s: %v", rule.ID, err)
		}
	}
}

func TestRuleRegistrySortedAndLookup(t *testing.T) {
	rules := Rules()
	for i := 1; i < len(rules); i++ {
		if rules[i-1].ID >= rules[i].ID {
			t.Fatalf("rules not sorted: %q then %q", rules[i-1].ID, rules[i].ID)
		}
	}
	rule, ok := Lookup("AMMIT-PRIV-001")
	if !ok || rule.Name != "privileged_mode" {
		t.Fatalf("Lookup by ID failed: %+v, %v", rule, ok)
	}
	rule, ok = Lookup("privileged_mode")
	if !ok || rule.ID != "AMMIT-PRIV-001" {
		t.Fatalf("Lookup by name failed: %+v, %v", rule, ok)
	}
}

func TestRunFiltersFindingsAndComputesVerdict(t *testing.T) {
	ins := &docker.Inspection{}
	ins.HostConfig.Privileged = true
	report := Run(&Target{Inspection: ins}, RunOptions{MinSeverity: SeverityHigh})
	if report.Verdict != VerdictDevoured {
		t.Fatalf("verdict = %q, want %q", report.Verdict, VerdictDevoured)
	}
	for _, finding := range report.Findings {
		if finding.Severity.Rank() < SeverityHigh.Rank() {
			t.Errorf("finding below minimum severity: %+v", finding)
		}
	}
	report = Run(&Target{Inspection: ins}, RunOptions{
		Ignore:      []string{"AMMIT-PRIV-001", "AMMIT-CAP-003"},
		MinSeverity: SeverityHigh,
	})
	if report.Verdict != VerdictWeighed {
		t.Fatalf("verdict after suppression = %q, want %q", report.Verdict, VerdictWeighed)
	}
}

func TestRunGoldenReports(t *testing.T) {
	for _, name := range []string{"hardened", "default", "hostile"} {
		t.Run(name, func(t *testing.T) {
			input, err := os.ReadFile(filepath.Join("testdata", name+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var ins docker.Inspection
			if err := json.Unmarshal(input, &ins); err != nil {
				t.Fatal(err)
			}
			report := Run(&Target{Inspection: &ins}, RunOptions{IncludePass: true})
			got, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, '\n')
			goldenPath := filepath.Join("testdata", name+".golden.json")
			if *updateGoldens {
				if err := os.WriteFile(goldenPath, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(goldenPath)
			if err != nil {
				t.Fatal(fmt.Errorf("read %s: %w (run with -update to create)", goldenPath, err))
			}
			if string(got) != string(want) {
				t.Errorf("golden mismatch for %s\n%s", name, got)
			}
		})
	}
}

func TestConfigFindsPrivilegedAndRoot(t *testing.T) {
	ins := &docker.Inspection{}
	ins.HostConfig.Privileged = true
	ins.Config.User = ""

	f := Config(ins)
	if !hasID(f, "CRITICAL", "AMMIT-PRIV-001") {
		t.Fatalf("expected privileged-mode critical finding, got %+v", f)
	}
	if !hasID(f, "HIGH", "AMMIT-USER-001") {
		t.Fatalf("expected runs-as-root high finding, got %+v", f)
	}
}

func TestConfigRecognizesHardening(t *testing.T) {
	ins := &docker.Inspection{}
	ins.Config.User = "10001"
	ins.HostConfig.ReadonlyRootfs = true
	ins.HostConfig.CapDrop = []string{"ALL"}
	ins.HostConfig.SecurityOpt = []string{"no-new-privileges:true"}

	f := Config(ins)
	if !hasID(f, "PASS", "AMMIT-USER-001") {
		t.Fatalf("expected non-root pass finding, got %+v", f)
	}
	if !hasID(f, "PASS", "AMMIT-FS-001") {
		t.Fatalf("expected read-only-rootfs pass finding, got %+v", f)
	}
	if !hasID(f, "PASS", "AMMIT-CAP-003") {
		t.Fatalf("expected cap-drop pass finding, got %+v", f)
	}
	if !hasID(f, "PASS", "AMMIT-SECOPT-001") {
		t.Fatalf("expected nnp pass finding, got %+v", f)
	}
}

func hasID(findings []Finding, sev, id string) bool {
	for _, finding := range findings {
		actualSeverity := string(finding.Severity)
		if finding.Status == StatusPass {
			actualSeverity = "PASS"
		}
		if strings.EqualFold(actualSeverity, sev) && finding.ID == id {
			return true
		}
	}
	return false
}

func TestIsRootUser(t *testing.T) {
	cases := map[string]bool{
		"":          true,
		"root":      true,
		"ROOT":      true,
		"0":         true,
		"0:0":       true,
		"root:root": true,
		"0:1000":    true,
		" root ":    true,
		"1000":      false,
		"1000:1000": false,
		"nginx":     false,
		"nobody:0":  false,
		"01":        false,
		"app:root":  false,
	}
	for in, want := range cases {
		if got := isRootUser(in); got != want {
			t.Errorf("isRootUser(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestConfigFlagsRootWithGroup(t *testing.T) {
	ins := &docker.Inspection{}
	ins.Config.User = "root:root"
	if !hasID(Config(ins), "HIGH", "AMMIT-USER-001") {
		t.Fatal("root:root must be reported as running as root")
	}
}

func TestConfigFlagsCapAddAll(t *testing.T) {
	ins := &docker.Inspection{}
	ins.HostConfig.CapAdd = []string{"ALL"}
	f := Config(ins)
	if !hasID(f, "CRITICAL", "AMMIT-CAP-001") {
		t.Fatalf("expected --cap-add ALL critical finding, got %+v", f)
	}
	ins.HostConfig.CapAdd = []string{"cap_sys_admin"}
	if !hasID(Config(ins), "HIGH", "AMMIT-CAP-002") {
		t.Fatal("expected CAP_ prefix and case to be normalised")
	}
}

func TestMatchSensitiveNormalisesRunPaths(t *testing.T) {
	for _, src := range []string{"/run/docker.sock", "/var/run/docker.sock", "/var/run/docker.sock/", "/run//docker.sock"} {
		sp, ok := matchSensitive(src)
		if !ok || sp.path != "/run/docker.sock" {
			t.Errorf("%q: expected docker.sock match, got %+v ok=%v", src, sp, ok)
		}
	}
	if sp, ok := matchSensitive("/etc/passwd"); !ok || sp.path != "/etc" {
		t.Errorf("/etc/passwd should match /etc, got %+v ok=%v", sp, ok)
	}
	if sp, ok := matchSensitive("/"); !ok || sp.path != "/" {
		t.Errorf("/ should match exactly, got %+v ok=%v", sp, ok)
	}
	for _, src := range []string{"/opt/data", "/etcetera", "/data/proc"} {
		if _, ok := matchSensitive(src); ok {
			t.Errorf("%q should not be sensitive", src)
		}
	}
	for _, src := range []string{"/etc/localtime", "/etc/timezone", "/etc/ssl/certs", "/etc/resolv.conf", "/dev/null", "/dev/shm"} {
		if _, ok := matchSensitive(src); ok {
			t.Errorf("benign mount %q must not be reported", src)
		}
	}
	if sp, ok := matchSensitive("/etc/shadow"); !ok || sp.path != "/etc/shadow" || !sp.alwaysCritical {
		t.Errorf("/etc/shadow should match its own critical entry, got %+v ok=%v", sp, ok)
	}
}

func TestConfigDockerSocketMountIsCriticalEvenReadOnly(t *testing.T) {
	ins := &docker.Inspection{}
	ins.HostConfig.Binds = []string{"/run/docker.sock:/var/run/docker.sock:ro"}
	ins.Mounts = append(ins.Mounts, struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		Mode        string `json:"Mode"`
		RW          bool   `json:"RW"`
		Propagation string `json:"Propagation"`
	}{Type: "bind", Source: "/run/docker.sock", Destination: "/var/run/docker.sock", Mode: "ro", RW: false})

	f := Config(ins)
	count := 0
	for _, x := range f {
		if x.ID == "AMMIT-MOUNT-001" {
			count++
			if x.Severity != "CRITICAL" {
				t.Errorf("docker.sock should be CRITICAL even read-only, got %s", x.Severity)
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly one mount finding (no Binds/Mounts duplicate), got %d: %+v", count, f)
	}
}

func TestConfigIgnoresNamedVolumes(t *testing.T) {
	ins := &docker.Inspection{}
	ins.Mounts = append(ins.Mounts, struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		Mode        string `json:"Mode"`
		RW          bool   `json:"RW"`
		Propagation string `json:"Propagation"`
	}{Type: "volume", Source: "/var/lib/docker/volumes/data/_data", Destination: "/data", RW: true})
	for _, x := range Config(ins) {
		if x.ID == "AMMIT-MOUNT-001" {
			t.Fatalf("named volume must not be reported as a host mount: %+v", x)
		}
	}
}

func TestConfigSecurityOptUnconfined(t *testing.T) {
	ins := &docker.Inspection{}
	ins.HostConfig.SecurityOpt = []string{"seccomp=unconfined", "apparmor:unconfined", "label=disable", "no-new-privileges:false"}
	f := Config(ins)
	for _, want := range []struct{ sev, id string }{
		{"HIGH", "AMMIT-SECOPT-002"},
		{"HIGH", "AMMIT-SECOPT-003"},
		{"MEDIUM", "AMMIT-SECOPT-004"},
		{"LOW", "AMMIT-SECOPT-001"},
	} {
		if !hasID(f, want.sev, want.id) {
			t.Errorf("expected %s %q, got %+v", want.sev, want.id, f)
		}
	}
	if hasID(f, "PASS", "AMMIT-SECOPT-001") {
		t.Error("no-new-privileges:false must not pass")
	}
}

func TestConfigHostDevices(t *testing.T) {
	ins := &docker.Inspection{}
	ins.HostConfig.Devices = append(ins.HostConfig.Devices, struct {
		PathOnHost        string `json:"PathOnHost"`
		PathInContainer   string `json:"PathInContainer"`
		CgroupPermissions string `json:"CgroupPermissions"`
	}{PathOnHost: "/dev/sda", PathInContainer: "/dev/sda", CgroupPermissions: "rwm"})
	if !hasID(Config(ins), "HIGH", "AMMIT-DEV-003") {
		t.Fatal("expected device finding")
	}
}

func TestConfigDoesNotTreatPrefixedNetworkNameAsHostNetwork(t *testing.T) {
	ins := &docker.Inspection{}
	ins.HostConfig.NetworkMode = "hosted-apps"
	if hasID(Config(ins), "MEDIUM", "AMMIT-NET-001") {
		t.Fatal("a network named hosted-apps is not host network mode")
	}
	ins.HostConfig.NetworkMode = "host"
	if !hasID(Config(ins), "MEDIUM", "AMMIT-NET-001") {
		t.Fatal("host network mode should be reported")
	}
}

func TestParseTrivyReportDetailText(t *testing.T) {
	raw := []byte(`{"Results":[{"Target":"img","Vulnerabilities":[
		{"VulnerabilityID":"CVE-1","PkgName":"openssl","PkgPath":"usr/lib/openssl","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"high","PrimaryURL":"https://avd.aquasec.com/nvd/cve-1","PublishedDate":"2026-01-02T03:04:05Z","Status":"fixed","Layer":{"Digest":"sha256:layer"},"CVSS":{"nvd":{"V2Score":7.5,"V2Vector":"AV:N","V3Score":9.8,"V3Vector":"CVSS:3.1/AV:N"}}},
		{"VulnerabilityID":"CVE-2","PkgName":"zlib","InstalledVersion":"2.0","Severity":"LOW"},
		{"VulnerabilityID":"CVE-3","PkgName":"mystery","InstalledVersion":"3.0","Severity":"UNKNOWN"}],
		"Secrets":[{"RuleID":"aws-access-key","Category":"cloud","Title":"AWS access key","Severity":"CRITICAL","StartLine":4,"EndLine":4,"Layer":{"Digest":"sha256:secret"}}],
		"Misconfigurations":[{"ID":"DS001","Title":"Root user","Message":"container runs as root","Severity":"HIGH","Status":"FAIL","PrimaryURL":"https://example.test/DS001","References":["https://docs.example.test/root"],"Layer":{"Digest":"sha256:config"}}]}]}`)
	f, err := parseTrivyReport(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 5 {
		t.Fatalf("expected 5 findings, got %d", len(f))
	}
	if f[0].Severity != SeverityHigh || f[0].Detail != "CVE-1 (openssl): installed 1.0, fixed in 1.1" {
		t.Errorf("unexpected finding: %+v", f[0])
	}
	if f[1].Detail != "CVE-2 (zlib): installed 2.0, no fix available" {
		t.Errorf("unexpected finding: %+v", f[1])
	}
	if f[2].Severity != SeverityInfo {
		t.Errorf("unknown Trivy severity should normalize to INFO: %+v", f[2])
	}
	if f[0].Evidence["package_path"] != "usr/lib/openssl" ||
		f[0].Evidence["primary_url"] != "https://avd.aquasec.com/nvd/cve-1" ||
		f[0].Evidence["published_date"] != "2026-01-02T03:04:05Z" ||
		f[0].Evidence["status"] != "fixed" ||
		f[0].Evidence["layer_digest"] != "sha256:layer" {
		t.Fatalf("vulnerability evidence missing metadata: %+v", f[0].Evidence)
	}
	cvss, ok := f[0].Evidence["cvss"].(map[string]any)
	nvd, nvdOK := cvss["nvd"].(map[string]any)
	if !ok || !nvdOK || nvd["v3_score"] != 9.8 || nvd["v3_vector"] != "CVSS:3.1/AV:N" {
		t.Fatalf("CVSS was not structured: %+v", f[0].Evidence["cvss"])
	}
	if len(f[0].References) != 1 || f[0].References[0] != "https://avd.aquasec.com/nvd/cve-1" {
		t.Fatalf("PrimaryURL missing from references: %v", f[0].References)
	}
	if f[3].ID != TrivySecretID || f[3].Evidence["rule_id"] != "aws-access-key" {
		t.Fatalf("secret finding is not stable and structured: %+v", f[3])
	}
	if f[4].ID != TrivyMisconfigID || f[4].Evidence["misconfiguration_id"] != "DS001" {
		t.Fatalf("misconfiguration finding is not stable and structured: %+v", f[4])
	}
}

func TestTrivyArgsPlumbOptions(t *testing.T) {
	args := trivyArgs("sha256:image", TrivyOptions{
		Scanners: "vuln,secret,misconfig", Offline: true, Severity: "HIGH,CRITICAL",
	})
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--scanners vuln,secret,misconfig",
		"--skip-db-update", "--offline-scan",
		"--severity HIGH,CRITICAL", "sha256:image",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("arguments %q missing %q", joined, want)
		}
	}
}
