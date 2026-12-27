package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/SNellerz/Ammit/internal/conformance"
	"github.com/SNellerz/Ammit/internal/report"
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
		snap := item.Snapshot
		snap.Provenance.CollectedAt = time.Unix(0, 0).UTC()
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
