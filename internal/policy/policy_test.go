package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SNellerz/Ammit/internal/scan"
)

func writePolicy(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadValidatesPolicy(t *testing.T) {
	path := writePolicy(t, `{
		"version":1,
		"fail_on":"HIGH",
		"ignore":[{"id":"AMMIT-MOUNT-001","reason":"runner socket","expires":"2028-01-01","targets":["ci-*"]}],
		"severity_overrides":{"AMMIT-NET-001":"INFO","AMMIT-CVE-SECRET":"LOW"}
	}`)
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != 1 || p.FailOn != "HIGH" || p.Source == "" {
		t.Fatalf("unexpected policy: %+v", p)
	}

	for name, body := range map[string]string{
		"version":  `{"version":2}`,
		"fail-on":  `{"version":1,"fail_on":"URGENT"}`,
		"reason":   `{"version":1,"ignore":[{"id":"AMMIT-MOUNT-001"}]}`,
		"expiry":   `{"version":1,"ignore":[{"id":"AMMIT-MOUNT-001","reason":"x","expires":"tomorrow"}]}`,
		"glob":     `{"version":1,"ignore":[{"id":"AMMIT-MOUNT-001","reason":"x","targets":["["]}]}`,
		"override": `{"version":1,"severity_overrides":{"AMMIT-NET-001":"URGENT"}}`,
		"unknown":  `{"version":1,"wat":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writePolicy(t, body))
			if err == nil {
				t.Fatalf("expected validation error for %s", body)
			}
		})
	}
}

func TestDiscoverPriority(t *testing.T) {
	root := t.TempDir()
	xdg := filepath.Join(root, "xdg")
	t.Setenv("XDG_CONFIG_HOME", xdg)
	xdgPolicy := filepath.Join(xdg, "ammit", "policy.json")
	if err := os.MkdirAll(filepath.Dir(xdgPolicy), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(xdgPolicy, []byte(`{"version":1,"fail_on":"MEDIUM"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Discover("", root)
	if err != nil || p == nil || p.FailOn != "MEDIUM" {
		t.Fatalf("XDG policy not discovered: %+v, %v", p, err)
	}

	local := filepath.Join(root, ".ammit.json")
	if err := os.WriteFile(local, []byte(`{"version":1,"fail_on":"HIGH"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err = Discover("", root)
	if err != nil || p == nil || p.FailOn != "HIGH" {
		t.Fatalf("local policy not discovered: %+v, %v", p, err)
	}
	explicit := writePolicy(t, `{"version":1,"fail_on":"LOW"}`)
	p, err = Discover(explicit, root)
	if err != nil || p.FailOn != "LOW" {
		t.Fatalf("explicit policy not preferred: %+v, %v", p, err)
	}
	if _, err := Discover(filepath.Join(root, "missing.json"), root); err == nil {
		t.Fatal("missing explicit policy did not return an error")
	}
}

func TestApplyUsesGlobExpiryAndOverride(t *testing.T) {
	p := &Policy{
		Version: 1,
		Source:  "/repo/.ammit.json",
		Ignore: []Ignore{
			{ID: "AMMIT-NET-001", Reason: "managed CI network", Expires: "2027-01-01", Targets: []string{"ci-*"}},
		},
		SeverityOverrides: map[string]string{"AMMIT-NET-001": "INFO"},
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	input := []scan.Finding{{
		ID: "AMMIT-NET-001", Name: "host_network", Severity: scan.SeverityHigh,
		Status: scan.StatusFail, Title: "Host network",
	}}
	active := p.Apply("ci-runner", input, time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC))
	if len(active) != 1 || active[0].Status != scan.StatusSuppressed ||
		active[0].Severity != scan.SeverityInfo || active[0].Suppression == nil ||
		active[0].Suppression.Source != p.Source {
		t.Fatalf("active suppression not applied: %+v", active)
	}
	other := p.Apply("production", input, time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC))
	if len(other) != 1 || other[0].Status != scan.StatusFail {
		t.Fatalf("glob unexpectedly matched: %+v", other)
	}
	expired := p.Apply("ci-runner", input, time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC))
	if len(expired) != 2 || expired[0].ID != "AMMIT-POLICY-001" ||
		expired[1].Status != scan.StatusFail {
		t.Fatalf("expired suppression did not reactivate: %+v", expired)
	}
	if !strings.Contains(expired[0].Detail, "expired on 2027-01-01") {
		t.Fatalf("expired detail missing date: %+v", expired[0])
	}
}
