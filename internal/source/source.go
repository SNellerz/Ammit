// Package source defines runtime- and artifact-specific collectors.
package source

import (
	"context"

	"github.com/SNellerz/Ammit/internal/snapshot"
)

type ResolveOptions struct {
	Namespace  string
	Context    string
	Selector   string
	Kubeconfig string
}

type Resolver interface {
	Resolve(context.Context, string, ResolveOptions) ([]snapshot.TargetRef, error)
}

type Collector interface {
	Kind() snapshot.SourceKind
	Resolve(context.Context, string, ResolveOptions) ([]snapshot.TargetRef, error)
	Collect(context.Context, snapshot.TargetRef) (snapshot.Snapshot, error)
}
