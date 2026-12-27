package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/mcp"
	"github.com/SNellerz/Ammit/internal/policy"
	"github.com/SNellerz/Ammit/internal/scan"
)

type mcpBackend struct {
	cli         *docker.Client
	policy      *policy.Policy
	imageMaxAge time.Duration
}

func runMCP(ctx context.Context, in io.Reader, out, diagnostics io.Writer, opt options) error {
	cli, err := docker.New(opt.host, docker.WithTimeout(opt.timeout))
	if err != nil {
		return &appError{Code: errDockerHost, Message: err.Error(), Cause: err}
	}
	cwd, err := os.Getwd()
	if err != nil {
		return &appError{Code: errInternal, Message: "determine current directory", Cause: err}
	}
	activePolicy, err := policy.Discover(opt.policyPath, cwd)
	if err != nil {
		return &appError{Code: errPolicy, Message: err.Error(), Cause: err}
	}
	return mcp.Serve(ctx, in, out, diagnostics, mcp.Server{
		Name: "ammit", Version: version,
		Backend: &mcpBackend{cli: cli, policy: activePolicy, imageMaxAge: opt.imageMaxAge},
	})
}

func (b *mcpBackend) List(ctx context.Context) (any, error) {
	return collectLs(ctx, b.cli)
}

func (b *mcpBackend) Config(ctx context.Context, target string) (any, error) {
	session, err := b.session(ctx, target)
	if err != nil {
		return nil, err
	}
	return session.collectConfig(), nil
}

func (b *mcpBackend) ScanContainer(ctx context.Context, target string, opts mcp.ScanOptions) (any, error) {
	session, err := b.session(ctx, target)
	if err != nil {
		return nil, err
	}
	return session.collectScan(b.scanOptions(opts)), nil
}

func (b *mcpBackend) ScanAll(ctx context.Context, opts mcp.ScanOptions) (any, error) {
	return collectScanAll(ctx, b.cli, b.imageMaxAge, b.scanOptions(opts))
}

func (b *mcpBackend) ScanHost(ctx context.Context, opts mcp.ScanOptions) (any, error) {
	return collectHost(ctx, b.cli, b.imageMaxAge, b.scanOptions(opts))
}

func (b *mcpBackend) ExplainRule(_ context.Context, id string) (any, error) {
	rule, ok := scan.Lookup(id)
	if !ok {
		return nil, fmt.Errorf("unknown rule %q", id)
	}
	return catalogRule(rule), nil
}

func (b *mcpBackend) Stats(ctx context.Context, target string) (any, error) {
	session, err := b.session(ctx, target)
	if err != nil {
		return nil, err
	}
	return session.collectStats()
}

func (b *mcpBackend) Recommend(ctx context.Context, target string) (any, error) {
	session, err := b.session(ctx, target)
	if err != nil {
		return nil, err
	}
	return session.collectRecommend(), nil
}

func (b *mcpBackend) session(ctx context.Context, target string) (*session, error) {
	ins, err := resolveInspection(ctx, b.cli, target)
	if err != nil {
		return nil, err
	}
	return newSession(ctx, b.cli, ins, b.imageMaxAge), nil
}

func (b *mcpBackend) scanOptions(opts mcp.ScanOptions) scanRunOptions {
	options := scanRunOptions{
		MinSeverity: scan.Severity(opts.MinSeverity),
		IncludePass: opts.IncludePass,
		Policy:      b.policy,
	}
	if b.policy != nil {
		options.FailOn = scan.Severity(b.policy.FailOn)
	}
	return options
}
