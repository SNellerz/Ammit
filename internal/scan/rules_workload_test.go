package scan

import (
	"testing"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

func statusOf(findings []Finding, id string) Status {
	for _, finding := range findings {
		if finding.ID == id {
			return finding.Status
		}
	}
	return ""
}

func TestUnauthenticatedDaemonAPI(t *testing.T) {
	cases := []struct {
		name     string
		warnings []string
		want     Status
	}{
		{"none", nil, StatusPass},
		{"unrelated", []string{"WARNING: No swap limit support"}, StatusPass},
		{"plain", []string{"WARNING: API is accessible on http://0.0.0.0:2375 without encryption."}, StatusFail},
		{"no client verification", []string{"[DEPRECATION NOTICE]: API is accessible on https://0.0.0.0:2376 without TLS client verification."}, StatusFail},
	}
	for _, test := range cases {
		findings := Run(&Target{Info: &docker.Info{Warnings: test.warnings}}, RunOptions{IncludePass: true}).Findings
		if got := statusOf(findings, "AMMIT-HOST-009"); got != test.want {
			t.Errorf("%s: status = %q, want %q", test.name, got, test.want)
		}
	}
}

func TestBroadDeviceRule(t *testing.T) {
	for rule, want := range map[string]bool{
		"a": true, "a *:* rwm": true, "c *:* rwm": true, "b *:* r": true, "c *:*": true,
		"c *:* m": false, "c 189:* rwm": false, "c 1:3 rwm": false, "": false,
	} {
		if got := broadDeviceRule(rule); got != want {
			t.Errorf("broadDeviceRule(%q) = %t, want %t", rule, got, want)
		}
	}
}

func TestSourceLimitedRulesAreNotUnknownElsewhere(t *testing.T) {
	unknown := UnknownFindings(snapshot.Snapshot{
		Target: snapshot.TargetRef{Kind: snapshot.SourceDocker}, Workload: &snapshot.Workload{},
	})
	if got := statusOf(unknown, "AMMIT-K8S-001"); got != "" {
		t.Errorf("Kubernetes rule reported %q for a Docker container", got)
	}
	unknown = UnknownFindings(snapshot.Snapshot{
		Target: snapshot.TargetRef{Kind: snapshot.SourceKubernetes}, Workload: &snapshot.Workload{},
	})
	if got := statusOf(unknown, "AMMIT-K8S-001"); got != StatusUnknown {
		t.Errorf("Kubernetes rule status = %q, want unknown", got)
	}
}

func TestBlankDockerNetworkIsDefaultBridge(t *testing.T) {
	for source, want := range map[snapshot.SourceKind]Status{
		snapshot.SourceDocker: StatusFail, snapshot.SourceCompose: StatusPass, snapshot.SourcePodman: "",
	} {
		findings := Run(&Target{Source: source, Workload: &snapshot.Workload{}}, RunOptions{IncludePass: true}).Findings
		if got := statusOf(findings, "AMMIT-NET-005"); got != want {
			t.Errorf("%s: status = %q, want %q", source, got, want)
		}
	}
}

func TestEveryRuleDeclaresInputs(t *testing.T) {
	for _, rule := range Rules() {
		if len(rule.Inputs) == 0 {
			t.Errorf("%s declares no inputs, so missing evidence would be silent", rule.ID)
		}
	}
}

func TestUnstatedGroupIsNotAPass(t *testing.T) {
	for group, want := range map[string]Status{"": "", "10001": StatusPass, "0": StatusFail} {
		findings := Run(&Target{Workload: &snapshot.Workload{User: "10001", PrimaryGroup: group}}, RunOptions{IncludePass: true}).Findings
		if got := statusOf(findings, "AMMIT-USER-002"); got != want {
			t.Errorf("group %q: status = %q, want %q", group, got, want)
		}
	}
}
