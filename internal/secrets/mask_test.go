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
