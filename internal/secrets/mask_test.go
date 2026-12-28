package secrets

import (
	"reflect"
	"testing"
)

func TestMaskText(t *testing.T) {
	cases := map[string]string{
		"postgres://user:hunter2@db:5432/app":   "postgres://" + Marker + "@db:5432/app",
		"redis://:p@ss@cache/0":                 "redis://" + Marker + "@cache/0",
		"amqp://user:pa/ss@queue/vhost":         "amqp://" + Marker + "@queue/vhost",
		"https://db/app?password=hunter2&tls=1": "https://db/app?password=" + Marker + "&tls=1",
		"mysql --password=hunter2 app":          "mysql --password=" + Marker + " app",
		"redis-server --requirepass hunter2":    "redis-server --requirepass " + Marker,
		"Authorization: Bearer abc.def":         "Authorization: " + Marker,
		"https://example.com:8443/a@b":          "https://example.com:8443/a@b",
		"nginx -g 'daemon off;'":                "nginx -g 'daemon off;'",
	}
	for in, want := range cases {
		if got := MaskText(in); got != want {
			t.Errorf("MaskText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMaskArgsHidesSeparateSecretValue(t *testing.T) {
	got := MaskArgs([]string{"server", "--api-token", "hunter2", "--secret", "--port", "80"})
	want := []string{"server", "--api-token", Marker, "--secret", "--port", "80"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MaskArgs = %q, want %q", got, want)
	}
}

func TestHasCredential(t *testing.T) {
	cases := map[string]bool{
		"postgres://user:hunter2@db:5432/app":     true,
		"https://db/app?password=hunter2":         true,
		"-Dspring.datasource.password=hunter2":    true,
		"mysql --password hunter2 app":            true,
		"curl -H 'Authorization: Bearer abc.def'": true,
		"ssh://git@example.invalid/repo":          false,
		"postgres://user:${DB_PASSWORD}@db/app":   false,
		"postgres://user:$(DB_PASSWORD)@db/app":   false,
		"--password-file=/run/secrets/db":         false,
		"--token=/run/secrets/token":              false,
		"Authorization: Bearer $TOKEN":            false,
		"primaryKey=id":                           false,
		"https://example.invalid:8443/a@b":        false,
		"postgres://" + Marker + "@db/app":        false,
	}
	for in, want := range cases {
		if got := HasCredential(in); got != want {
			t.Errorf("HasCredential(%q) = %t, want %t", in, got, want)
		}
	}
}

func TestHasCredentialArgs(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"server", "--api-token", "hunter2"}, true},
		{[]string{"server", "--api-token", "$(API_TOKEN)"}, false},
		{[]string{"server", "--token-file", "/run/secrets/token"}, false},
		{[]string{"server", "--secret", "--port", "80"}, false},
	}
	for _, test := range cases {
		if got := HasCredentialArgs(test.args); got != test.want {
			t.Errorf("HasCredentialArgs(%q) = %t, want %t", test.args, got, test.want)
		}
	}
}

func TestSensitiveKeyKnownExceptions(t *testing.T) {
	for key, want := range map[string]bool{
		"NODE_TLS_REJECT_UNAUTHORIZED": false, "PWD": false, "SSH_AUTH_SOCK": false,
		"DB_PWD": true, "NPM_AUTH": true, "API_KEY": true,
	} {
		if got := SensitiveKey(key); got != want {
			t.Errorf("SensitiveKey(%q) = %t, want %t", key, got, want)
		}
	}
}
