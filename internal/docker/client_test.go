package docker

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNewBlocksInsecureHTTPHostByDefault(t *testing.T) {
	t.Setenv("AMMIT_INSECURE_DOCKER_HOST", "")
	_, err := New("http://127.0.0.1:2375")
	if err == nil {
		t.Fatal("expected insecure host to be blocked")
	}
	if !strings.Contains(err.Error(), "AMMIT_INSECURE_DOCKER_HOST") {
		t.Fatalf("expected opt-in guidance in error, got %v", err)
	}
}

func TestClientNegotiatesDownAndDecodesInfoAndImage(t *testing.T) {
	t.Setenv("AMMIT_INSECURE_DOCKER_HOST", "1")
	var requested []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = append(requested, r.URL.Path)
		switch r.URL.Path {
		case "/_ping":
			w.Header().Set("API-Version", "1.41")
			_, _ = w.Write([]byte("OK"))
		case "/v1.41/info":
			_, _ = w.Write([]byte(`{"ServerVersion":"24.0","CgroupVersion":"2","SecurityOptions":["name=seccomp,profile=builtin"],"Swarm":{"LocalNodeState":"inactive"},"RegistryConfig":{"InsecureRegistryCIDRs":[]}}`))
		case "/v1.41/images/sha256:test/json":
			_, _ = w.Write([]byte(`{"Id":"sha256:test","RepoDigests":["app@sha256:test"],"Created":"2026-01-01T00:00:00Z","Os":"linux","Architecture":"amd64","Config":{"User":"1000"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	client, err := New(server.URL, WithTimeout(7*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if client.http.Timeout != 7*time.Second {
		t.Fatalf("timeout = %v", client.http.Timeout)
	}
	if err := client.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	info, err := client.Info(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if info.ServerVersion != "24.0" || info.Swarm.LocalNodeState != "inactive" {
		t.Fatalf("unexpected info: %+v", info)
	}
	image, err := client.ImageInspect(t.Context(), "sha256:test")
	if err != nil {
		t.Fatal(err)
	}
	if len(image.RepoDigests) != 1 || image.Config.User != "1000" {
		t.Fatalf("unexpected image: %+v", image)
	}
	if got := strings.Join(requested, ","); !strings.Contains(got, "/v1.41/info") {
		t.Fatalf("client did not negotiate to daemon API: %s", got)
	}
}

func TestNewLoadsTLSClientCertificateAndNegotiatesUp(t *testing.T) {
	var path string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("API-Version", "1.99")
		path = r.URL.Path
		_, _ = w.Write([]byte(`{}`))
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()

	// The test server's key pair doubles as the client certificate.
	pair := server.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	for name, data := range map[string][]byte{
		"ca.pem": certificate, "cert.pem": certificate,
		"key.pem": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("AMMIT_INSECURE_DOCKER_HOST", "")
	t.Setenv("DOCKER_CERT_PATH", dir)

	client, err := New("tcp://" + strings.TrimPrefix(server.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	// No Ping: the first request must negotiate by itself.
	if _, err := client.Info(t.Context()); err != nil {
		t.Fatal(err)
	}
	if path != "/"+maxAPIVersion+"/info" {
		t.Fatalf("request path = %q", path)
	}
}

func TestWithTimeoutRejectsNonPositiveValues(t *testing.T) {
	if _, err := New("", WithTimeout(0)); err == nil {
		t.Fatal("expected invalid timeout error")
	}
}

func TestNewTCPDefaultsToHTTPS(t *testing.T) {
	t.Setenv("AMMIT_INSECURE_DOCKER_HOST", "")
	c, err := New("tcp://1.2.3.4:2376")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, want := c.host, "https://1.2.3.4:2376"; got != want {
		t.Fatalf("host = %q, want %q", got, want)
	}
}

func TestNewTCPCanOptIntoHTTP(t *testing.T) {
	t.Setenv("AMMIT_INSECURE_DOCKER_HOST", "1")
	c, err := New("tcp://1.2.3.4:2375")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, want := c.host, "http://1.2.3.4:2375"; got != want {
		t.Fatalf("host = %q, want %q", got, want)
	}
}

func TestNewLegacyEnvCanOptIntoHTTP(t *testing.T) {
	t.Setenv("AMMIT_INSECURE_DOCKER_HOST", "")
	t.Setenv("CDEBUG_INSECURE_DOCKER_HOST", "1")
	c, err := New("tcp://1.2.3.4:2375")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, want := c.host, "http://1.2.3.4:2375"; got != want {
		t.Fatalf("host = %q, want %q", got, want)
	}
}

func TestResolveFromListAmbiguousPrefix(t *testing.T) {
	list := []ContainerSummary{
		{ID: "abc1111111111111111111111111111111111111111111111111111111111111", Names: []string{"/api-1"}},
		{ID: "abc2222222222222222222222222222222222222222222222222222222222222", Names: []string{"/api-2"}},
	}

	_, err := resolveFromList(list, "abc")
	if err == nil {
		t.Fatal("expected ambiguous match error")
	}
	if !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous in error, got %v", err)
	}
}

func TestResolveFromListByName(t *testing.T) {
	list := []ContainerSummary{
		{ID: "abc1111111111111111111111111111111111111111111111111111111111111", Names: []string{"/api"}},
		{ID: "def2222222222222222222222222222222222222222222222222222222222222", Names: []string{"/worker"}},
	}

	ct, err := resolveFromList(list, "worker")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got, want := ct.ID, list[1].ID; got != want {
		t.Fatalf("id = %q, want %q", got, want)
	}
}

func TestResolveFromListSentinelErrors(t *testing.T) {
	list := []ContainerSummary{
		{ID: "abc1111111111111111111111111111111111111111111111111111111111111", Names: []string{"/api-1"}},
		{ID: "abc2222222222222222222222222222222222222222222222222222222222222", Names: []string{"/api-2"}},
	}
	if _, err := resolveFromList(list, "abc"); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("expected ErrAmbiguous, got %v", err)
	}
	if _, err := resolveFromList(list, "zzz"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
	if _, err := resolveFromList(list, "abc1"); err != nil {
		t.Fatalf("unique prefix should resolve, got %v", err)
	}
}
