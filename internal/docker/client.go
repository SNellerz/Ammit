// Package docker is a minimal, dependency-free client for the Docker Engine
// API. It talks to the daemon over the unix socket (or a tcp host) using only
// the Go standard library, so the resulting binary stays tiny and statically
// linkable into a scratch image.
package docker

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The API version range Ammit speaks. The daemon's version is adopted up to the
// maximum; the fallback applies when the daemon does not report one.
const (
	maxAPIVersion      = "v1.52"
	fallbackAPIVersion = "v1.44"
)

// Client is a thin wrapper around an *http.Client wired to the Docker socket.
type Client struct {
	http       *http.Client
	host       string // the scheme://host portion used to build URLs
	version    string // pinned API version, e.g. "v1.44"
	negotiated bool
	mu         sync.Mutex
}

// APIVersion returns the API version currently used by this client.
func (c *Client) APIVersion() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.version
}

// Option customizes a Docker client without changing the New call for callers
// that only need the default settings.
type Option func(*clientOptions) error

type clientOptions struct {
	timeout time.Duration
}

// WithTimeout sets the per-request Docker API timeout.
func WithTimeout(timeout time.Duration) Option {
	return func(options *clientOptions) error {
		if timeout <= 0 {
			return fmt.Errorf("Docker client timeout must be greater than 0")
		}
		options.timeout = timeout
		return nil
	}
}

// New builds a client. If host is empty it honours DOCKER_HOST, then falls back
// to the default unix socket. Supported host forms:
//
//	unix:///var/run/docker.sock
//	/var/run/docker.sock           (bare path treated as unix socket)
//	tcp://1.2.3.4:2375
func New(host string, opts ...Option) (*Client, error) {
	options := clientOptions{timeout: 30 * time.Second}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&options); err != nil {
			return nil, err
		}
	}
	if host == "" {
		host = os.Getenv("DOCKER_HOST")
	}
	if host == "" {
		host = "unix:///var/run/docker.sock"
	}

	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	var baseHost string
	allowInsecureRemote := envTrueAny("AMMIT_INSECURE_DOCKER_HOST", "CDEBUG_INSECURE_DOCKER_HOST")

	switch {
	case strings.HasPrefix(host, "unix://"), strings.HasPrefix(host, "/"):
		sockPath := strings.TrimPrefix(host, "unix://")
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, "unix", sockPath)
		}
		// The host part of the URL is irrelevant for unix sockets but must be
		// a valid, constant value.
		baseHost = "http://docker"
	case strings.HasPrefix(host, "tcp://"):
		proto := "https://"
		if allowInsecureRemote {
			proto = "http://"
		}
		baseHost = proto + strings.TrimPrefix(host, "tcp://")
	case strings.HasPrefix(host, "http://"), strings.HasPrefix(host, "https://"):
		if strings.HasPrefix(host, "http://") && !allowInsecureRemote {
			return nil, fmt.Errorf("insecure Docker host %q blocked; use https:// or set AMMIT_INSECURE_DOCKER_HOST=1 to allow plain HTTP", host)
		}
		baseHost = host
	default:
		return nil, fmt.Errorf("unsupported DOCKER_HOST scheme: %q", host)
	}

	if strings.HasPrefix(baseHost, "https://") {
		if err := configureTLS(transport.TLSClientConfig); err != nil {
			return nil, err
		}
	}

	return &Client{
		http:    &http.Client{Transport: transport, Timeout: options.timeout},
		host:    baseHost,
		version: fallbackAPIVersion,
	}, nil
}

// configureTLS loads the files the Docker CLI uses for a TLS daemon: ca.pem,
// cert.pem and key.pem from DOCKER_CERT_PATH, or from ~/.docker when
// DOCKER_TLS_VERIFY is set. The server certificate is always verified.
func configureTLS(config *tls.Config) error {
	dir := os.Getenv("DOCKER_CERT_PATH")
	explicit := dir != ""
	if !explicit {
		if os.Getenv("DOCKER_TLS_VERIFY") == "" {
			return nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("locate Docker TLS certificates: %w", err)
		}
		dir = filepath.Join(home, ".docker")
	}

	ca, caErr := os.ReadFile(filepath.Join(dir, "ca.pem"))
	switch {
	case caErr == nil:
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return fmt.Errorf("no certificates found in %s", filepath.Join(dir, "ca.pem"))
		}
		config.RootCAs = pool
	case !errors.Is(caErr, os.ErrNotExist):
		return fmt.Errorf("read Docker CA certificate: %w", caErr)
	}

	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	_, certErr := os.Stat(certFile)
	if errors.Is(certErr, os.ErrNotExist) {
		if explicit && caErr != nil {
			return fmt.Errorf("DOCKER_CERT_PATH %q holds neither ca.pem nor cert.pem", dir)
		}
		return nil
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load Docker client certificate: %w", err)
	}
	config.Certificates = []tls.Certificate{certificate}
	return nil
}

// get performs a GET against the API and decodes the JSON body into out. It
// negotiates the API version first, so callers need not Ping.
func (c *Client) get(ctx context.Context, path string, query url.Values, out any) error {
	c.mu.Lock()
	negotiated := c.negotiated
	c.mu.Unlock()
	if !negotiated {
		if _, _, err := c.negotiate(ctx); err != nil {
			return fmt.Errorf("contacting docker daemon: %w (is the socket mounted?)", err)
		}
	}
	return c.do(ctx, path, query, out)
}

func (c *Client) do(ctx context.Context, path string, query url.Values, out any) error {
	c.mu.Lock()
	version := c.version
	c.mu.Unlock()
	u := c.host + "/" + version + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("contacting docker daemon: %w (is the socket mounted?)", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return ErrNotFound
	}
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("docker api %s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// ErrNotFound is returned when the daemon reports a 404 for a resource, or
// when no container matches a user-supplied reference.
var ErrNotFound = errors.New("not found")

// ErrAmbiguous is returned when a short reference matches several containers.
var ErrAmbiguous = errors.New("ambiguous container reference")

// refError carries a user-facing message while unwrapping to a sentinel so
// callers can branch with errors.Is.
type refError struct {
	msg      string
	sentinel error
}

func (e *refError) Error() string { return e.msg }
func (e *refError) Unwrap() error { return e.sentinel }

// Ping verifies the daemon is reachable and negotiates the API version.
func (c *Client) Ping(ctx context.Context) error {
	status, body, err := c.negotiate(ctx)
	if err == nil {
		if status < 400 {
			return nil
		}
		if status != http.StatusNotFound {
			return fmt.Errorf("docker api /_ping returned %d: %s", status, body)
		}
	}
	// Compatibility with restricted proxies and older test daemons that only
	// expose versioned endpoints. If the unversioned request failed, retain the
	// original pin rather than guessing from an error.
	return c.do(ctx, "/_ping", nil, nil)
}

// negotiate calls the unversioned ping and adopts the daemon's API version,
// capped at the newest one Ammit supports.
func (c *Client) negotiate(ctx context.Context) (status int, body string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.host+"/_ping", nil)
	if err != nil {
		return 0, "", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 && resp.StatusCode != http.StatusNotFound {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return resp.StatusCode, strings.TrimSpace(string(data)), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.negotiated = true
	if resp.StatusCode < 400 {
		if version, ok := negotiateVersion(resp.Header.Get("API-Version"), maxAPIVersion); ok {
			c.version = version
		}
	}
	return resp.StatusCode, "", nil
}

func negotiateVersion(daemon, current string) (string, bool) {
	daemon = strings.TrimPrefix(strings.TrimSpace(daemon), "v")
	current = strings.TrimPrefix(strings.TrimSpace(current), "v")
	daemonMajor, daemonMinor, err := parseAPIVersion(daemon)
	if err != nil {
		return "", false
	}
	currentMajor, currentMinor, err := parseAPIVersion(current)
	if err != nil || daemonMajor != currentMajor {
		return "", false
	}
	if daemonMinor < currentMinor {
		return "v" + strconv.Itoa(daemonMajor) + "." + strconv.Itoa(daemonMinor), true
	}
	return "v" + current, true
}

func parseAPIVersion(value string) (int, int, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid API version %q", value)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, err
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || major < 1 || minor < 0 {
		return 0, 0, fmt.Errorf("invalid API version %q", value)
	}
	return major, minor, nil
}

// ContainerSummary is a trimmed view of /containers/json entries.
type ContainerSummary struct {
	ID     string   `json:"Id"`
	Names  []string `json:"Names"`
	Image  string   `json:"Image"`
	State  string   `json:"State"`
	Status string   `json:"Status"`
}

// List returns running containers (all=true includes stopped).
func (c *Client) List(ctx context.Context, all bool) ([]ContainerSummary, error) {
	q := url.Values{}
	if all {
		q.Set("all", "true")
	}
	var out []ContainerSummary
	err := c.get(ctx, "/containers/json", q, &out)
	return out, err
}

// Resolve turns a user-supplied name or short ID into a full container ID.
func (c *Client) Resolve(ctx context.Context, ref string) (ContainerSummary, error) {
	list, err := c.List(ctx, true)
	if err != nil {
		return ContainerSummary{}, err
	}
	return resolveFromList(list, ref)
}

func resolveFromList(list []ContainerSummary, ref string) (ContainerSummary, error) {
	ref = strings.TrimPrefix(strings.TrimSpace(ref), "/")
	if ref == "" {
		return ContainerSummary{}, fmt.Errorf("empty container reference")
	}

	matches := make([]ContainerSummary, 0, 4)
	seen := map[string]bool{}
	add := func(ct ContainerSummary) {
		if !seen[ct.ID] {
			seen[ct.ID] = true
			matches = append(matches, ct)
		}
	}

	for _, ct := range list {
		if ct.ID == ref {
			return ct, nil
		}
		if strings.HasPrefix(ct.ID, ref) {
			add(ct)
		}
		for _, n := range ct.Names {
			if strings.TrimPrefix(n, "/") == ref {
				add(ct)
				break
			}
		}
	}

	switch len(matches) {
	case 0:
		return ContainerSummary{}, &refError{msg: fmt.Sprintf("no container matching %q", ref), sentinel: ErrNotFound}
	case 1:
		return matches[0], nil
	default:
		sort.Slice(matches, func(i, j int) bool { return matches[i].ID < matches[j].ID })
		choices := make([]string, 0, len(matches))
		for _, m := range matches {
			choices = append(choices, fmt.Sprintf("%s(%s)", shortID(m.ID), firstName(m.Names)))
		}
		return ContainerSummary{}, &refError{
			msg:      fmt.Sprintf("container reference %q is ambiguous; matches: %s", ref, strings.Join(choices, ", ")),
			sentinel: ErrAmbiguous,
		}
	}
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func firstName(names []string) string {
	if len(names) == 0 {
		return "unnamed"
	}
	return strings.TrimPrefix(names[0], "/")
}

func envTrue(name string) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(name)))
	return v == "1" || v == "true" || v == "yes" || v == "on"
}

func envTrueAny(primary, legacy string) bool {
	if envTrue(primary) {
		return true
	}
	return envTrue(legacy)
}

// Inspect returns the full inspection document for a container, decoded into
// the typed subset we use. Fields not modelled are ignored, keeping the client
// resilient to API drift.
func (c *Client) Inspect(ctx context.Context, id string) (*Inspection, error) {
	var out Inspection
	if err := c.get(ctx, "/containers/"+id+"/json", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Info returns daemon-level configuration and security posture.
func (c *Client) Info(ctx context.Context) (*Info, error) {
	var out Info
	if err := c.get(ctx, "/info", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ImageInspect returns image metadata used for provenance, user and age rules.
func (c *Client) ImageInspect(ctx context.Context, id string) (*ImageInspection, error) {
	var out ImageInspection
	if err := c.get(ctx, "/images/"+url.PathEscape(id)+"/json", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Stats fetches CPU/memory/IO/network usage. Because a single one-shot sample
// has an empty precpu block (making CPU% read as zero), we take two samples a
// short interval apart and stitch the first into the second's precpu fields so
// downstream CPU-delta maths is correct.
func (c *Client) Stats(ctx context.Context, id string) (*StatsSample, error) {
	first, err := c.statsOnce(ctx, id)
	if err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(500 * time.Millisecond):
	}
	second, err := c.statsOnce(ctx, id)
	if err != nil {
		// Fall back to the first sample (CPU% may read low) rather than failing.
		return first, nil
	}
	second.PreCPUStats = first.CPUStats
	return second, nil
}

// statsOnce fetches a single non-streaming sample.
func (c *Client) statsOnce(ctx context.Context, id string) (*StatsSample, error) {
	q := url.Values{}
	q.Set("stream", "false")
	q.Set("one-shot", "true")
	var out StatsSample
	if err := c.get(ctx, "/containers/"+id+"/stats", q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
