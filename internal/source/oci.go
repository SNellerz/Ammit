package source

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/secrets"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

const maxOCIJSONBytes = 16 << 20

type OCICollector struct {
	AmmitVersion string
	Ruleset      string
}

type ociArchive struct {
	files map[string][]byte
}

type ociIndex struct {
	Manifests []ociDescriptor `json:"manifests"`
}

type ociDescriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Platform    struct {
		Architecture string `json:"architecture"`
		OS           string `json:"os"`
	} `json:"platform,omitempty"`
}

type ociManifest struct {
	Config      ociDescriptor     `json:"config"`
	Layers      []ociDescriptor   `json:"layers"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type ociImageConfig struct {
	Created      string `json:"created"`
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Config       struct {
		User         string              `json:"User"`
		Env          []string            `json:"Env"`
		Entrypoint   []string            `json:"Entrypoint"`
		Cmd          []string            `json:"Cmd"`
		Labels       map[string]string   `json:"Labels"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
	} `json:"config"`
}

func (c *OCICollector) Kind() snapshot.SourceKind { return snapshot.SourceOCI }

func (c *OCICollector) Resolve(_ context.Context, target string, _ ResolveOptions) ([]snapshot.TargetRef, error) {
	path, archive, err := parseOCITarget(target)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat OCI target %q: %w", path, err)
	}
	if archive && info.IsDir() {
		return nil, fmt.Errorf("OCI archive target %q is a directory", path)
	}
	if !archive && !info.IsDir() {
		archive = strings.HasSuffix(strings.ToLower(path), ".tar")
		if !archive {
			return nil, fmt.Errorf("OCI layout target %q is not a directory", path)
		}
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	uri := "oci-layout://" + absolute
	if archive {
		uri = "oci-archive://" + absolute
	}
	return []snapshot.TargetRef{{
		Kind: snapshot.SourceOCI, URI: uri, Name: filepath.Base(absolute),
	}}, nil
}

func parseOCITarget(target string) (path string, archive bool, err error) {
	target = strings.TrimSpace(target)
	switch {
	case strings.HasPrefix(target, "oci-layout://"):
		parsed, err := url.Parse(target)
		if err != nil {
			return "", false, fmt.Errorf("parse OCI layout URI: %w", err)
		}
		path = parsed.Path
	case strings.HasPrefix(target, "oci-archive://"):
		parsed, err := url.Parse(target)
		if err != nil {
			return "", false, fmt.Errorf("parse OCI archive URI: %w", err)
		}
		path = parsed.Path
		archive = true
	default:
		path = target
		archive = strings.HasSuffix(strings.ToLower(target), ".tar") ||
			strings.HasSuffix(strings.ToLower(target), ".tar.gz") ||
			strings.HasSuffix(strings.ToLower(target), ".tgz")
	}
	if path == "" {
		return "", false, errors.New("OCI target path is required")
	}
	return path, archive, nil
}

func (c *OCICollector) Collect(_ context.Context, target snapshot.TargetRef) (snapshot.Snapshot, error) {
	path, archive, err := parseOCITarget(target.URI)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	var readFile func(string) ([]byte, error)
	if archive {
		contents, err := readOCIArchive(path)
		if err != nil {
			return snapshot.Snapshot{}, err
		}
		readFile = contents.readFile
	} else {
		root, err := filepath.EvalSymlinks(path)
		if err != nil {
			return snapshot.Snapshot{}, fmt.Errorf("resolve OCI layout: %w", err)
		}
		readFile = func(name string) ([]byte, error) {
			return readLayoutFile(root, name)
		}
	}

	indexData, err := readFile("index.json")
	if err != nil {
		return snapshot.Snapshot{}, fmt.Errorf("read OCI index: %w", err)
	}
	var index ociIndex
	if err := decodeOCIJSON(indexData, &index); err != nil {
		return snapshot.Snapshot{}, fmt.Errorf("decode OCI index: %w", err)
	}
	if len(index.Manifests) == 0 {
		return snapshot.Snapshot{}, errors.New("OCI index contains no manifests")
	}
	descriptor := firstImageManifest(index.Manifests)
	manifestData, err := readBlob(readFile, descriptor.Digest, descriptor.Size)
	if err != nil {
		return snapshot.Snapshot{}, fmt.Errorf("read OCI manifest: %w", err)
	}
	if isOCIIndex(descriptor.MediaType) {
		var nested ociIndex
		if err := decodeOCIJSON(manifestData, &nested); err != nil {
			return snapshot.Snapshot{}, fmt.Errorf("decode nested OCI index: %w", err)
		}
		if len(nested.Manifests) == 0 {
			return snapshot.Snapshot{}, errors.New("nested OCI index contains no manifests")
		}
		descriptor = firstImageManifest(nested.Manifests)
		manifestData, err = readBlob(readFile, descriptor.Digest, descriptor.Size)
		if err != nil {
			return snapshot.Snapshot{}, fmt.Errorf("read nested OCI manifest: %w", err)
		}
	}
	var manifest ociManifest
	if err := decodeOCIJSON(manifestData, &manifest); err != nil {
		return snapshot.Snapshot{}, fmt.Errorf("decode OCI manifest: %w", err)
	}
	configData, err := readBlob(readFile, manifest.Config.Digest, manifest.Config.Size)
	if err != nil {
		return snapshot.Snapshot{}, fmt.Errorf("read OCI config: %w", err)
	}
	var config ociImageConfig
	if err := decodeOCIJSON(configData, &config); err != nil {
		return snapshot.Snapshot{}, fmt.Errorf("decode OCI config: %w", err)
	}

	reference := target.Name
	if tagged := descriptor.Annotations["org.opencontainers.image.ref.name"]; tagged != "" {
		reference = tagged
	}
	return c.snapshot(target, reference, descriptor, config, manifest, time.Now().UTC()), nil
}

func (c *OCICollector) snapshot(target snapshot.TargetRef, reference string, descriptor ociDescriptor, config ociImageConfig, manifest ociManifest, collectedAt time.Time) snapshot.Snapshot {
	env := make([]snapshot.EnvironmentValue, 0, len(config.Config.Env))
	redactedEnv := make([]string, 0, len(config.Config.Env))
	for _, entry := range config.Config.Env {
		key, value, _ := strings.Cut(entry, "=")
		sensitive := secrets.SensitiveKey(key)
		if sensitive {
			value = "[REDACTED]"
			redactedEnv = append(redactedEnv, key+"=[REDACTED]")
		} else {
			redactedEnv = append(redactedEnv, entry)
		}
		env = append(env, snapshot.EnvironmentValue{
			Key: key, Value: value, Masked: sensitive, Sensitive: sensitive,
		})
	}
	ports := make([]snapshot.Port, 0, len(config.Config.ExposedPorts))
	for port := range config.Config.ExposedPorts {
		ports = append(ports, snapshot.Port{Container: port})
	}
	sort.SliceStable(ports, func(i, j int) bool { return ports[i].Container < ports[j].Container })
	workload := &snapshot.Workload{
		Identity: target.URI, ImageRef: reference, ImageID: descriptor.Digest,
		Runtime: "not_applicable", State: "image", User: config.Config.User,
		Environment: env, Ports: ports,
	}
	observations := []snapshot.Observation{
		observed("workload.identity", target.URI, "OCI image"),
		observed("workload.image_ref", reference, "OCI index"),
		observed("workload.user", config.Config.User, "OCI config"),
		observed("workload.environment", len(config.Config.Env), "OCI config"),
		observed("image.id", descriptor.Digest, "OCI manifest"),
		observed("image.reference", reference, "OCI index"),
		observed("image.created", config.Created, "OCI config"),
		observed("image.user", config.Config.User, "OCI config"),
		observed("workload.ports", len(ports), "OCI config"),
		unsupportedOCI("workload.runtime"),
		unsupportedOCI("workload.state"),
		unsupportedOCI("workload.privileged"),
		unsupportedOCI("workload.capabilities"),
		unsupportedOCI("workload.security_options"),
		unsupportedOCI("workload.readonly_rootfs"),
		unsupportedOCI("workload.mounts"),
		unsupportedOCI("workload.devices"),
		unsupportedOCI("workload.namespaces"),
		unsupportedOCI("workload.resources"),
		unsupportedOCI("workload.publish_all_ports"),
		unsupportedOCI("workload.extra_hosts"),
		unsupportedOCI("workload.log_driver"),
		unsupportedOCI("workload.masked_paths"),
		unsupportedOCI("workload.readonly_paths"),
		unsupportedOCI("workload.sysctls"),
		unsupportedOCI("workload.apparmor_profile"),
		unsupportedOCI("host.runtime"),
		unsupportedOCI("host.security_options"),
		unsupportedOCI("host.cgroup"),
		unsupportedOCI("host.userns_remap"),
		unsupportedOCI("host.live_restore"),
		unsupportedOCI("host.experimental"),
		unsupportedOCI("host.insecure_registries"),
		unsupportedOCI("host.swarm_state"),
	}
	image := &snapshot.Image{
		ID: descriptor.Digest, Reference: reference, RepoDigests: []string{reference + "@" + descriptor.Digest},
		Created: config.Created, Architecture: config.Architecture, OS: config.OS,
		Labels: config.Config.Labels, User: config.Config.User, Environment: redactedEnv,
	}
	return snapshot.Snapshot{
		Target: target, Workload: workload, Image: image, Observations: observations,
		Coverage: snapshot.BuildCoverage(observations),
		Provenance: snapshot.Provenance{
			Source: snapshot.SourceOCI, CollectedAt: collectedAt, Collector: "oci-stdlib",
			AmmitVersion: c.AmmitVersion, RulesetVersion: c.Ruleset,
		},
	}
}

func unsupportedOCI(field string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationNotApplicable,
		Confidence: snapshot.ConfidenceDefinitive, Source: "OCI image",
		Detail: "runtime setting is not present in an OCI image",
	}
}

func firstImageManifest(manifests []ociDescriptor) ociDescriptor {
	for _, descriptor := range manifests {
		if isOCIImageManifest(descriptor.MediaType) || isOCIIndex(descriptor.MediaType) {
			return descriptor
		}
	}
	return manifests[0]
}

func isOCIImageManifest(mediaType string) bool {
	return strings.Contains(mediaType, "image.manifest")
}

func isOCIIndex(mediaType string) bool {
	return strings.Contains(mediaType, "image.index")
}

func readBlob(readFile func(string) ([]byte, error), digest string, expected int64) ([]byte, error) {
	algorithm, encoded, ok := strings.Cut(digest, ":")
	if !ok || algorithm != "sha256" || len(encoded) != sha256.Size*2 {
		return nil, fmt.Errorf("unsupported digest %q", digest)
	}
	for _, r := range encoded {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return nil, fmt.Errorf("invalid sha256 digest %q", digest)
		}
	}
	data, err := readFile(filepath.ToSlash(filepath.Join("blobs", "sha256", encoded)))
	if err != nil {
		return nil, err
	}
	if expected > 0 && int64(len(data)) != expected {
		return nil, fmt.Errorf("digest %s has size %d, expected %d", digest, len(data), expected)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != encoded {
		return nil, fmt.Errorf("digest verification failed for %s", digest)
	}
	return data, nil
}

func decodeOCIJSON(data []byte, value any) error {
	decoder := json.NewDecoder(strings.NewReader(string(data)))
	if err := decoder.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

func readLimitedFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxOCIJSONBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxOCIJSONBytes {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, maxOCIJSONBytes)
	}
	return data, nil
}

func readLayoutFile(root, name string) ([]byte, error) {
	name = filepath.Clean(name)
	if name == "." || strings.HasPrefix(name, "..") || filepath.IsAbs(name) {
		return nil, fmt.Errorf("invalid OCI path %q", name)
	}
	file := filepath.Join(root, name)
	resolved, err := filepath.EvalSymlinks(file)
	if err != nil {
		return nil, err
	}
	relative, err := filepath.Rel(root, resolved)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("OCI path %q escapes layout root", name)
	}
	return readLimitedFile(resolved)
}

func readOCIArchive(path string) (*ociArchive, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var reader io.Reader = file
	if strings.HasSuffix(strings.ToLower(path), ".gz") || strings.HasSuffix(strings.ToLower(path), ".tgz") {
		gzipReader, err := gzip.NewReader(file)
		if err != nil {
			return nil, fmt.Errorf("open gzip archive: %w", err)
		}
		defer gzipReader.Close()
		reader = gzipReader
	}
	tarReader := tar.NewReader(reader)
	files := map[string][]byte{}
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read OCI archive: %w", err)
		}
		name := filepath.ToSlash(filepath.Clean(header.Name))
		if name == "." || strings.HasPrefix(name, "../") || filepath.IsAbs(name) || name != header.Name {
			return nil, fmt.Errorf("unsafe archive path %q", header.Name)
		}
		if header.Typeflag != tar.TypeReg {
			continue
		}
		if header.Size < 0 || header.Size > maxOCIJSONBytes {
			return nil, fmt.Errorf("OCI archive member %q exceeds %d bytes", header.Name, maxOCIJSONBytes)
		}
		data, err := io.ReadAll(io.LimitReader(tarReader, header.Size+1))
		if err != nil {
			return nil, fmt.Errorf("read OCI archive member %q: %w", header.Name, err)
		}
		if int64(len(data)) != header.Size {
			return nil, fmt.Errorf("short OCI archive member %q", header.Name)
		}
		files[name] = data
	}
	return &ociArchive{files: files}, nil
}

func (a *ociArchive) readFile(name string) ([]byte, error) {
	name = filepath.ToSlash(filepath.Clean(name))
	data, ok := a.files[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return append([]byte(nil), data...), nil
}
