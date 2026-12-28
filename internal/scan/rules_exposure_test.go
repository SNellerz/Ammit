package scan

import (
	"testing"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestDebugListener(t *testing.T) {
	for text, want := range map[string]bool{
		"node --inspect=0.0.0.0:9229 app.js":                               true,
		"node --inspect-brk=0.0.0.0 app.js":                                true,
		"node --inspect=[::]:9229 app.js":                                  true,
		"java -agentlib:jdwp=transport=dt_socket,server=y,address=*:5005":  true,
		"java -Xrunjdwp:transport=dt_socket,server=y,address=0.0.0.0:5005": true,
		"python -m debugpy --listen 0.0.0.0:5678 app.py":                   true,
		"dlv exec /app --headless --listen=:2345":                          true,
		"node --inspect app.js":                                            false,
		"node --inspect=9229 app.js":                                       false,
		"node --inspect=127.0.0.1:9229 app.js":                             false,
		"java -agentlib:jdwp=transport=dt_socket,server=y,address=5005":    false,
		"python -m debugpy --listen 5678 app.py":                           false,
		"dlv exec /app --headless --listen=127.0.0.1:2345":                 false,
		"server --listen 0.0.0.0:8080":                                     false,
	} {
		if got := debugListener(text) != ""; got != want {
			t.Errorf("debugListener(%q) = %t, want %t", text, got, want)
		}
	}
}

func TestRemoteScript(t *testing.T) {
	for text, want := range map[string]bool{
		"curl -fsSL https://x.invalid/i.sh | sh":              true,
		"curl https://x.invalid/i?a=1&b=2 | bash -s -- -y":    true,
		"wget -qO- https://x.invalid/i.sh | sudo /bin/bash":   true,
		`bash -c "$(curl -fsSL https://x.invalid/i.sh)"`:      true,
		"bash <(curl -s https://x.invalid/i.sh)":              true,
		"curl -f https://x.invalid/ready || sh fallback.sh":   false,
		"curl -f https://x.invalid/ready || /bin/sh retry.sh": false,
		"curl -o f https://x.invalid/f && cat f | sh":         false,
		"curl https://x.invalid/f | sha256sum":                false,
		"curl https://x.invalid/f | jq .":                     false,
		"sh -c /app":                                          false,
	} {
		if got := remoteScript.MatchString(text); got != want {
			t.Errorf("remoteScript(%q) = %t, want %t", text, got, want)
		}
	}
}

func TestDisablesTLS(t *testing.T) {
	for _, test := range []struct {
		key, value string
		want       bool
	}{
		{"NODE_TLS_REJECT_UNAUTHORIZED", "0", true},
		{"NODE_TLS_REJECT_UNAUTHORIZED", "1", false},
		{"npm_config_strict_ssl", "false", true},
		{"VAULT_SKIP_VERIFY", "", false},
		{"VAULT_SKIP_VERIFY", "true", true},
		{"GIT_SSL_NO_VERIFY", "false", true}, // Git checks only that it is set.
		{"MODE", "0", false},
	} {
		if got := disablesTLS(test.key, test.value); got != test.want {
			t.Errorf("disablesTLS(%q, %q) = %t, want %t", test.key, test.value, got, test.want)
		}
	}
}

func TestCredentialMount(t *testing.T) {
	for source, want := range map[string]bool{
		"/home/user/.ssh": true, "/Users/user/.aws/credentials": true, "/srv/ci/.config/gcloud": true,
		`C:\Users\user\.kube\config`: true, "/root/.netrc": true, "/home/user/.docker/config.json": true,
		"/home/user/.docker/run/docker.sock": false, "/home/user/.config/app": false,
		"/srv/ssh": false, "/": false, "": false,
	} {
		if got := credentialMount(source) != ""; got != want {
			t.Errorf("credentialMount(%q) = %t, want %t", source, got, want)
		}
	}
}

func TestEngineSocketsInUserDirectories(t *testing.T) {
	for _, source := range []string{
		"/run/user/1000/docker.sock", "/Users/user/.docker/run/docker.sock", "/run/user/1000/podman/podman.sock",
	} {
		if match, ok := matchSensitive(source); !ok || !match.alwaysCritical {
			t.Errorf("matchSensitive(%q) = %+v, %t; want an engine socket", source, match, ok)
		}
	}
}

func TestDeviceTier(t *testing.T) {
	for device, want := range map[string]string{
		"/dev/sda": "block", "/dev/vda1": "block", "/dev/xvda": "block", "/dev/mapper/root": "block",
		"/dev/disk/by-id/x": "block", "/dev": "block", "/dev/": "block", "/dev/net/tun": "virtual",
		"/dev/kvm": "virtual", "/dev/mem": "critical", "/dev/snd": "other", "/dev/video0": "other",
	} {
		if got := deviceTier(device); got != want {
			t.Errorf("deviceTier(%q) = %q, want %q", device, got, want)
		}
	}
}

func TestResourceLimitsUnenforced(t *testing.T) {
	for warning, want := range map[string]Status{
		"":                                  StatusPass,
		"WARNING: No swap limit support":    StatusPass,
		"WARNING: No memory limit support":  StatusFail,
		"WARNING: No cpu cfs quota support": StatusFail,
		"WARNING: Running in rootless-mode without cgroups. Systemd is required to enable cgroups in rootless-mode.": StatusFail,
	} {
		findings := Run(&Target{Info: &docker.Info{Warnings: []string{warning}}}, RunOptions{IncludePass: true}).Findings
		if got := statusOf(findings, "AMMIT-HOST-010"); got != want {
			t.Errorf("%q: status = %q, want %q", warning, got, want)
		}
	}
}

func TestEngineEndpointNeedsTLS(t *testing.T) {
	for _, test := range []struct {
		host, verify string
		want         Status
	}{
		{"tcp://engine.invalid:2375", "", StatusFail},
		{"tcp://engine.invalid:2376", "1", StatusPass},
		{"unix:///var/run/docker.sock", "", StatusPass},
		{"ssh://user@engine.invalid", "", StatusPass},
	} {
		workload := &snapshot.Workload{Environment: []snapshot.EnvironmentValue{
			{Key: "DOCKER_HOST", Value: test.host}, {Key: "DOCKER_TLS_VERIFY", Value: test.verify},
		}}
		findings := Run(&Target{Workload: workload}, RunOptions{IncludePass: true}).Findings
		if got := statusOf(findings, "AMMIT-ENV-005"); got != test.want {
			t.Errorf("%s: status = %q, want %q", test.host, got, test.want)
		}
	}
}
