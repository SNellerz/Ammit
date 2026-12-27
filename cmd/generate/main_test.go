package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestArtifactsAreDeterministic(t *testing.T) {
	first, err := Artifacts()
	if err != nil {
		t.Fatal(err)
	}
	second, err := Artifacts()
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != len(second) {
		t.Fatalf("artifact count changed: %d != %d", len(first), len(second))
	}
	for name, data := range first {
		other, ok := second[name]
		if !ok {
			t.Fatalf("artifact %q disappeared", name)
		}
		if !bytes.Equal(data, other) {
			t.Fatalf("artifact %q is nondeterministic", name)
		}
	}
}

func TestCommittedGeneratedArtifactsAreCurrent(t *testing.T) {
	root, err := repositoryRoot()
	if err != nil {
		t.Fatal(err)
	}
	artifacts, err := Artifacts()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range artifacts {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("read %s: %v (run go generate ./...)", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s is stale; run go generate ./...", name)
		}
	}
}
