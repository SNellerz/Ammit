package source

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SNellerz/Ammit/internal/snapshot"
)

func TestOCICollectorReadsLayoutAndRedactsEnvironment(t *testing.T) {
	root := writeOCILayout(t, ociTestConfig{
		Created: "2026-01-01T00:00:00Z", Architecture: "amd64", OS: "linux",
		User: "0", Env: []string{"NORMAL=yes", "API_TOKEN=secret"},
	})
	collector := &OCICollector{AmmitVersion: "test", Ruleset: "test"}
	targets, err := collector.Resolve(t.Context(), root, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := collector.Collect(t.Context(), targets[0])
	if err != nil {
		t.Fatal(err)
	}
	if snap.Target.Kind != snapshot.SourceOCI || snap.Image == nil || snap.Image.Created == "" {
		t.Fatalf("incomplete OCI snapshot: %+v", snap)
	}
	if snap.Workload.User != "0" || len(snap.Workload.Environment) != 2 {
		t.Fatalf("OCI workload config missing: %+v", snap.Workload)
	}
	for _, env := range snap.Workload.Environment {
		if env.Key == "API_TOKEN" && (env.Value != "[REDACTED]" || !env.Masked) {
			t.Fatalf("secret was not redacted: %+v", env)
		}
	}
	if snap.Coverage.Overall != snapshot.CoveragePartial {
		t.Fatalf("OCI coverage = %s, want partial", snap.Coverage.Overall)
	}
}

func TestOCICollectorReadsTarArchive(t *testing.T) {
	layout := writeOCILayout(t, ociTestConfig{User: "1000"})
	archivePath := filepath.Join(t.TempDir(), "image.tar")
	archive, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(archive)
	err = filepath.Walk(layout, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if info.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(layout, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		header := &tar.Header{Name: filepath.ToSlash(relative), Mode: 0o644, Size: int64(len(data))}
		if err := tw.WriteHeader(header); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}

	collector := &OCICollector{}
	targets, err := collector.Resolve(t.Context(), archivePath, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := collector.Collect(t.Context(), targets[0]); err != nil {
		t.Fatal(err)
	}
}

func TestOCICollectorRejectsUnsafeArchivePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsafe.tar")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(file)
	data := []byte("{}")
	if err := tw.WriteHeader(&tar.Header{Name: "../index.json", Mode: 0o644, Size: int64(len(data))}); err != nil {
		t.Fatal(err)
	}
	_, _ = tw.Write(data)
	_ = tw.Close()
	_ = file.Close()
	_, err = readOCIArchive(path)
	if err == nil || !strings.Contains(err.Error(), "unsafe archive path") {
		t.Fatalf("unsafe archive accepted: %v", err)
	}
}

func TestOCICollectorRejectsLayoutSymlinkEscape(t *testing.T) {
	root := writeOCILayout(t, ociTestConfig{})
	external := filepath.Join(t.TempDir(), "index.json")
	if err := os.WriteFile(external, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	index := filepath.Join(root, "index.json")
	if err := os.Remove(index); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, index); err != nil {
		t.Fatal(err)
	}
	collector := &OCICollector{}
	targets, err := collector.Resolve(t.Context(), root, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = collector.Collect(t.Context(), targets[0])
	if err == nil || !strings.Contains(err.Error(), "escapes layout root") {
		t.Fatalf("layout symlink escape accepted: %v", err)
	}
}

func TestOCICollectorSkipsArtifactAndUnknownPlatformDescriptors(t *testing.T) {
	attestation := ociDescriptor{
		MediaType: "application/vnd.oci.image.manifest.v1+json",
		Digest:    "sha256:attestation",
		Annotations: map[string]string{
			"vnd.docker.reference.type": "attestation-manifest",
		},
	}
	unknown := ociDescriptor{
		MediaType: "application/vnd.oci.image.manifest.v1+json",
		Digest:    "sha256:unknown",
	}
	unknown.Platform.OS = "unknown"
	unknown.Platform.Architecture = "unknown"
	artifact := ociDescriptor{
		MediaType:    "application/vnd.oci.image.manifest.v1+json",
		ArtifactType: "application/vnd.example.sbom",
		Digest:       "sha256:artifact",
	}
	image := ociDescriptor{
		MediaType: "application/vnd.oci.image.manifest.v1+json",
		Digest:    "sha256:image",
	}
	image.Platform.OS = "linux"
	image.Platform.Architecture = "amd64"

	if got := firstImageManifest([]ociDescriptor{attestation, unknown, artifact, image}); got.Digest != image.Digest {
		t.Fatalf("selected descriptor = %q, want %q", got.Digest, image.Digest)
	}
}

func TestOCICollectorTreatsAbsentCreatedAsUnknown(t *testing.T) {
	root := writeOCILayout(t, ociTestConfig{
		Architecture: "amd64", OS: "linux", User: "10001",
	})
	collector := &OCICollector{}
	targets, err := collector.Resolve(t.Context(), root, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := collector.Collect(t.Context(), targets[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, observation := range snap.Observations {
		if observation.Field == "image.created" {
			if observation.State != snapshot.ObservationUnsupported {
				t.Fatalf("created observation = %s, want unsupported", observation.State)
			}
			return
		}
	}
	t.Fatal("image.created observation missing")
}

func TestOCICollectorRequiresPlatformForAmbiguousIndex(t *testing.T) {
	root := t.TempDir()
	manifests := []ociDescriptor{
		{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: "sha256:amd64"},
		{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: "sha256:arm64"},
	}
	manifests[0].Platform.OS, manifests[0].Platform.Architecture = "linux", "amd64"
	manifests[1].Platform.OS, manifests[1].Platform.Architecture = "linux", "arm64"
	index, err := json.Marshal(ociIndex{Manifests: manifests})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.json"), index, 0o644); err != nil {
		t.Fatal(err)
	}
	collector := &OCICollector{}
	targets, err := collector.Resolve(t.Context(), root, ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	snap, err := collector.Collect(t.Context(), targets[0])
	if err != nil {
		t.Fatal(err)
	}
	user := findObservation(t, snap.Observations, "workload.user")
	if user.State != snapshot.ObservationUnsupported {
		t.Fatalf("user observation = %s, want unsupported", user.State)
	}

	selected, ambiguous := selectImageManifest(manifests, "linux/arm64")
	if ambiguous || selected.Digest != "sha256:arm64" {
		t.Fatalf("selected = %+v, ambiguous = %v", selected, ambiguous)
	}
}

type ociTestConfig struct {
	Created      string
	Architecture string
	OS           string
	User         string
	Env          []string
}

func writeOCILayout(t *testing.T, config ociTestConfig) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "blobs", "sha256"), 0o755); err != nil {
		t.Fatal(err)
	}
	configObject := map[string]any{
		"architecture": config.Architecture, "os": config.OS,
		"config": map[string]any{
			"User": config.User, "Env": config.Env, "Labels": map[string]string{"test": "oci"},
		},
		"rootfs":  map[string]any{"type": "layers", "diff_ids": []string{}},
		"history": []any{},
	}
	if config.Created != "" {
		configObject["created"] = config.Created
	}
	configData, err := json.Marshal(configObject)
	if err != nil {
		t.Fatal(err)
	}
	configDigest := writeOCIBlob(t, root, configData)
	manifestData, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config": map[string]any{
			"mediaType": "application/vnd.oci.image.config.v1+json",
			"digest":    configDigest, "size": len(configData),
		},
		"layers": []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	manifestDigest := writeOCIBlob(t, root, manifestData)
	indexData, err := json.Marshal(map[string]any{
		"schemaVersion": 2,
		"manifests": []any{map[string]any{
			"mediaType": "application/vnd.oci.image.manifest.v1+json",
			"digest":    manifestDigest, "size": len(manifestData),
			"annotations": map[string]string{"org.opencontainers.image.ref.name": "example/app:1.0"},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.json"), indexData, 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func writeOCIBlob(t *testing.T, root string, data []byte) string {
	t.Helper()
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(root, "blobs", "sha256", digest), data, 0o644); err != nil {
		t.Fatal(err)
	}
	return "sha256:" + digest
}
