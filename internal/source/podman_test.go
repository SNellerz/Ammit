package source

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestResolvePodmanHostPrecedence(t *testing.T) {
	t.Setenv("CONTAINER_HOST", "unix:///tmp/container.sock")
	t.Setenv("XDG_RUNTIME_DIR", "/tmp/runtime")
	got, err := resolvePodmanHost("")
	if err != nil {
		t.Fatal(err)
	}
	if got != "unix:///tmp/container.sock" {
		t.Fatalf("CONTAINER_HOST host = %q", got)
	}
	got, err = resolvePodmanHost("unix:///tmp/explicit.sock")
	if err != nil || got != "unix:///tmp/explicit.sock" {
		t.Fatalf("explicit host = %q, %v", got, err)
	}
}

func TestResolvePodmanHostUsesRootlessSocket(t *testing.T) {
	t.Setenv("CONTAINER_HOST", "")
	t.Setenv("XDG_RUNTIME_DIR", "/tmp/runtime")
	got, err := resolvePodmanHost("")
	if err != nil {
		t.Fatal(err)
	}
	want := "unix://" + filepath.Join("/tmp/runtime", "podman", "podman.sock")
	if got != want {
		t.Fatalf("host = %q, want %q", got, want)
	}
}

func TestResolvePodmanHostRejectsSSH(t *testing.T) {
	_, err := resolvePodmanHost("ssh://user@example/run/podman.sock")
	if err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("SSH endpoint accepted: %v", err)
	}
}
