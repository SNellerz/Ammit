package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/conformance"
	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
	"github.com/SNellerz/Ammit/internal/source"
)

func runConformance(stdout io.Writer, corpusPath string, strict bool) error {
	root, err := repositoryRootForConformance()
	if err != nil {
		return err
	}
	if corpusPath == "" {
		corpusPath, err = conformance.DefaultCorpusPath(root)
		if err != nil {
			return err
		}
	}
	corpus, err := conformance.Load(corpusPath)
	if err != nil {
		return err
	}
	audits := make(map[string]report.AuditReport, len(corpus.Cases))
	for _, item := range corpus.Cases {
		if isHostCase(item) {
			audit, hostErr := auditHostFixture(root, item)
			if hostErr != nil {
				return fmt.Errorf("collect conformance case %q: %w", item.ID, hostErr)
			}
			audits[item.ID] = audit
			continue
		}
		snap, collectErr := collectConformanceSnapshot(root, item)
		if collectErr != nil {
			return fmt.Errorf("collect conformance case %q: %w", item.ID, collectErr)
		}
		if item.SourceConfiguration.CollectedAt != nil {
			snap.Provenance.CollectedAt = *item.SourceConfiguration.CollectedAt
		}
		snap.Coverage = snapshot.BuildCoverage(snap.Observations)
		audit := collectSnapshotAudit(snap, scanRunOptions{IncludePass: true})
		audits[item.ID] = audit
	}
	result, err := conformance.Run(corpus, audits)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(stdout)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		return err
	}
	if strict && result.Failed > 0 {
		return &appError{Code: errPolicyFailed, Message: fmt.Sprintf("%d conformance cases failed", result.Failed)}
	}
	return nil
}

func collectConformanceSnapshot(root string, item conformance.Case) (snapshot.Snapshot, error) {
	if item.Snapshot != nil {
		return *item.Snapshot, nil
	}
	paths := make([]string, 0, len(item.SourceConfiguration.Fixtures))
	for _, fixture := range item.SourceConfiguration.Fixtures {
		paths = append(paths, filepath.Join(root, "test", "conformance", filepath.FromSlash(fixture)))
	}
	switch item.Source {
	case snapshot.SourceDocker, snapshot.SourcePodman:
		return collectDockerFixture(item, paths)
	case snapshot.SourceContainerd:
		return collectCommandFixture(item, paths, "crictl")
	case snapshot.SourceKubernetes:
		return collectCommandFixture(item, paths, "kubectl")
	case snapshot.SourceCompose:
		return collectComposeFixture(item, paths)
	case snapshot.SourceOCI:
		return collectOCIFixture(item, paths)
	default:
		return snapshot.Snapshot{}, fmt.Errorf("unsupported source %q", item.Source)
	}
}

// isHostCase reports whether a Docker case holds only daemon information, which
// is what "ammit host" evaluates.
func isHostCase(item conformance.Case) bool {
	fixtures := item.SourceConfiguration.Fixtures
	return item.Source == snapshot.SourceDocker && item.Snapshot == nil &&
		len(fixtures) == 1 && filepath.Base(fixtures[0]) == "info.json"
}

func auditHostFixture(root string, item conformance.Case) (report.AuditReport, error) {
	data, err := os.ReadFile(filepath.Join(root, "test", "conformance", filepath.FromSlash(item.SourceConfiguration.Fixtures[0])))
	if err != nil {
		return report.AuditReport{}, err
	}
	info := new(docker.Info)
	if err := json.Unmarshal(data, info); err != nil {
		return report.AuditReport{}, fmt.Errorf("decode info.json: %w", err)
	}
	result := scan.Run(&scan.Target{Info: info}, scan.RunOptions{IncludePass: true})
	return report.AuditReport{
		Source: item.Source, Ruleset: result.Ruleset, Verdict: result.Verdict,
		Coverage: source.ConvertDocker(nil, info, nil, source.DockerConvertOptions{}).Coverage,
		Findings: toFindingRows(result.Findings),
	}, nil
}

func collectDockerFixture(item conformance.Case, paths []string) (snapshot.Snapshot, error) {
	files := fixtureByBase(paths)
	inspection := new(docker.Inspection)
	info := new(docker.Info)
	image := new(docker.ImageInspection)
	for _, entry := range []struct {
		name  string
		value any
	}{
		{"inspect.json", inspection}, {"info.json", info}, {"image.json", image},
	} {
		path, ok := files[entry.name]
		if !ok {
			return snapshot.Snapshot{}, fmt.Errorf("missing %s fixture", entry.name)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return snapshot.Snapshot{}, err
		}
		if err := json.Unmarshal(data, entry.value); err != nil {
			return snapshot.Snapshot{}, fmt.Errorf("decode %s: %w", entry.name, err)
		}
	}
	target := snapshot.TargetRef{
		Kind: item.Source, URI: string(item.Source) + "://" + inspection.ID,
		Name: strings.TrimPrefix(inspection.Name, "/"),
	}
	options := source.DockerConvertOptions{Target: target, CollectedAt: time.Now().UTC()}
	if item.Source == snapshot.SourcePodman {
		return source.ConvertPodman(inspection, info, image, options), nil
	}
	return source.ConvertDocker(inspection, info, image, options), nil
}

func collectOCIFixture(item conformance.Case, paths []string) (snapshot.Snapshot, error) {
	if len(paths) == 0 {
		return snapshot.Snapshot{}, errors.New("OCI conformance case has no fixtures")
	}
	root := filepath.Dir(paths[0])
	for _, path := range paths {
		if filepath.Base(path) == "oci-layout" {
			root = filepath.Dir(path)
		}
	}
	collector := &source.OCICollector{}
	absolute, err := filepath.Abs(root)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	target := snapshot.TargetRef{
		Kind: snapshot.SourceOCI, URI: "oci-layout://" + filepath.ToSlash(absolute),
		Name: filepath.Base(root), Selector: item.SourceConfiguration.Target,
	}
	return collector.Collect(context.Background(), target)
}

func collectComposeFixture(item conformance.Case, paths []string) (snapshot.Snapshot, error) {
	configPath, ok := fixtureByBase(paths)["config.json"]
	if !ok {
		return snapshot.Snapshot{}, errors.New("Compose conformance case is missing config.json")
	}
	helper, cleanup, err := fixtureCommand(configPath, nil)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	defer cleanup()
	collector := &source.ComposeCollector{Command: helper}
	targetName := item.SourceConfiguration.Target
	if targetName == "" {
		targetName = item.SourceConfiguration.TargetService
	}
	targets, err := collector.Resolve(context.Background(), configPath, source.ResolveOptions{Selector: targetName})
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	if len(targets) != 1 {
		return snapshot.Snapshot{}, fmt.Errorf("Compose fixture resolved %d services, set source_configuration.target", len(targets))
	}
	return collector.Collect(context.Background(), targets[0])
}

func collectCommandFixture(item conformance.Case, paths []string, command string) (snapshot.Snapshot, error) {
	files := fixtureByBase(paths)
	var collector source.Collector
	var targetHint string
	switch command {
	case "kubectl":
		podPath, ok := files["pod.json"]
		if !ok {
			return snapshot.Snapshot{}, errors.New("Kubernetes conformance case is missing pod.json")
		}
		helper, cleanup, err := fixtureCommand(podPath, nil)
		if err != nil {
			return snapshot.Snapshot{}, err
		}
		defer cleanup()
		kube := &source.KubernetesCollector{Command: helper}
		collector = kube
		targetHint = item.SourceConfiguration.Target
		if targetHint == "" {
			data, err := os.ReadFile(podPath)
			if err != nil {
				return snapshot.Snapshot{}, err
			}
			var pod struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
			}
			if err := json.Unmarshal(data, &pod); err != nil {
				return snapshot.Snapshot{}, err
			}
			targetHint = pod.Metadata.Name
		}
	case "crictl":
		routes := map[string]string{
			"ps": files["ps.json"], "inspect": files["inspect.json"], "images": files["images.json"],
		}
		for name, path := range routes {
			if path == "" {
				return snapshot.Snapshot{}, fmt.Errorf("containerd conformance case is missing %s fixture", name)
			}
		}
		helper, cleanup, err := fixtureCommand("", routes)
		if err != nil {
			return snapshot.Snapshot{}, err
		}
		defer cleanup()
		collector = &source.ContainerdCollector{Command: helper}
		targetHint = item.SourceConfiguration.Target
		if targetHint == "" {
			data, err := os.ReadFile(files["ps.json"])
			if err != nil {
				return snapshot.Snapshot{}, err
			}
			var payload struct {
				Containers []struct {
					ID string `json:"id"`
				} `json:"containers"`
			}
			if err := json.Unmarshal(data, &payload); err != nil {
				return snapshot.Snapshot{}, err
			}
			if len(payload.Containers) == 0 {
				return snapshot.Snapshot{}, errors.New("containerd fixture contains no containers")
			}
			targetHint = payload.Containers[0].ID
		}
	default:
		return snapshot.Snapshot{}, fmt.Errorf("unsupported fixture command %q", command)
	}
	targets, err := collector.Resolve(context.Background(), targetHint, source.ResolveOptions{})
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	if len(targets) != 1 {
		return snapshot.Snapshot{}, fmt.Errorf("%s fixture resolved %d targets, set source_configuration.target", command, len(targets))
	}
	return collector.Collect(context.Background(), targets[0])
}

func fixtureByBase(paths []string) map[string]string {
	files := make(map[string]string, len(paths))
	for _, path := range paths {
		files[filepath.Base(path)] = path
	}
	return files
}

func fixtureCommand(fallback string, routes map[string]string) (string, func(), error) {
	dir, err := os.MkdirTemp("", "ammit-conformance-*")
	if err != nil {
		return "", nil, err
	}
	path := filepath.Join(dir, "fixture-command")
	var body strings.Builder
	body.WriteString("#!/bin/sh\n")
	if fallback != "" {
		fmt.Fprintf(&body, "cat %q\n", fallback)
	} else {
		for route, output := range routes {
			fmt.Fprintf(&body, "case \"$1\" in %s) cat %q ;; esac\n", route, output)
		}
		body.WriteString("exit 0\n")
	}
	if err := os.WriteFile(path, []byte(body.String()), 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", nil, err
	}
	return path, func() { _ = os.RemoveAll(dir) }, nil
}

func repositoryRootForConformance() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("could not locate repository root")
		}
		dir = parent
	}
}
