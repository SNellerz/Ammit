package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/attackpath"
	"github.com/SNellerz/Ammit/internal/baseline"
	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/mcp"
	"github.com/SNellerz/Ammit/internal/policy"
	"github.com/SNellerz/Ammit/internal/remediation"
	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/snapshot"
	"github.com/SNellerz/Ammit/internal/source"
)

type mcpBackend struct {
	cli         *docker.Client
	policy      *policy.Policy
	imageMaxAge time.Duration
	timeout     time.Duration
	podmanHost  string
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
		Backend: &mcpBackend{
			cli: cli, policy: activePolicy, imageMaxAge: opt.imageMaxAge,
			timeout: opt.timeout, podmanHost: opt.host,
		},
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

func (b *mcpBackend) Audit(ctx context.Context, target string, opts mcp.ScanOptions) (any, error) {
	if opts.Source == string(snapshot.SourceOCI) {
		return b.auditOCI(ctx, target, opts)
	}
	if opts.Source == string(snapshot.SourcePodman) {
		return b.auditPodman(ctx, target, opts)
	}
	if opts.Source == string(snapshot.SourceCompose) {
		return b.auditCompose(ctx, target, opts)
	}
	if opts.Source == string(snapshot.SourceContainerd) {
		return b.auditContainerd(ctx, target, opts)
	}
	if opts.Source == string(snapshot.SourceKubernetes) {
		return b.auditKubernetes(ctx, target, opts)
	}
	session, err := b.session(ctx, target)
	if err != nil {
		return nil, err
	}
	return session.collectAudit(b.scanOptions(opts)), nil
}

func (b *mcpBackend) Coverage(ctx context.Context, target string, opts mcp.ScanOptions) (any, error) {
	if opts.Source == string(snapshot.SourceOCI) {
		data, err := b.auditOCI(ctx, target, opts)
		if err != nil {
			return nil, err
		}
		return coverageFromAudit(data.(auditReport)), nil
	}
	if opts.Source == string(snapshot.SourcePodman) {
		data, err := b.auditPodman(ctx, target, opts)
		if err != nil {
			return nil, err
		}
		return coverageFromAudit(data.(auditReport)), nil
	}
	if opts.Source == string(snapshot.SourceCompose) {
		data, err := b.auditCompose(ctx, target, opts)
		if err != nil {
			return nil, err
		}
		switch value := data.(type) {
		case auditReport:
			return coverageFromAudit(value), nil
		case auditAllReport:
			return report.CoverageReport{
				Target: target, Source: value.Results[0].Source, Coverage: value.Coverage,
				Verdict: value.Verdict, Unknown: len(value.Coverage.Unknowns),
			}, nil
		}
	}
	if opts.Source == string(snapshot.SourceContainerd) {
		data, err := b.auditContainerd(ctx, target, opts)
		if err != nil {
			return nil, err
		}
		switch value := data.(type) {
		case auditReport:
			return coverageFromAudit(value), nil
		case auditAllReport:
			return report.CoverageReport{
				Target: target, Source: snapshot.SourceContainerd, Coverage: value.Coverage,
				Verdict: value.Verdict, Unknown: len(value.Coverage.Unknowns),
			}, nil
		}
	}
	if opts.Source == string(snapshot.SourceKubernetes) {
		data, err := b.auditKubernetes(ctx, target, opts)
		if err != nil {
			return nil, err
		}
		switch value := data.(type) {
		case auditReport:
			return coverageFromAudit(value), nil
		case auditAllReport:
			return report.CoverageReport{
				Target: target, Source: snapshot.SourceKubernetes, Coverage: value.Coverage,
				Verdict: value.Verdict, Unknown: len(value.Coverage.Unknowns),
			}, nil
		}
	}
	session, err := b.session(ctx, target)
	if err != nil {
		return nil, err
	}
	audit := session.collectAudit(b.scanOptions(opts))
	return coverageFromAudit(audit), nil
}

func (b *mcpBackend) AttackPaths(ctx context.Context, target string, opts mcp.ScanOptions) (any, error) {
	data, err := b.Audit(ctx, target, opts)
	if err != nil {
		return nil, err
	}
	switch audit := data.(type) {
	case auditReport:
		return attackPathReport{
			Target: audit.Target, Source: audit.Source,
			Graph: attackpath.Graph{Paths: audit.AttackPaths},
		}, nil
	case auditAllReport:
		paths := []attackpath.Path{}
		for _, result := range audit.Results {
			paths = append(paths, result.AttackPaths...)
		}
		source := snapshot.SourceDocker
		if len(audit.Results) > 0 {
			source = audit.Results[0].Source
		}
		return attackPathReport{
			Target: target, Source: source, Graph: attackpath.Graph{Paths: paths},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported audit result %T", data)
	}
}

func (b *mcpBackend) PlanRemediation(ctx context.Context, target, findingID string, opts mcp.ScanOptions) (any, error) {
	data, err := b.Audit(ctx, target, opts)
	if err != nil {
		return nil, err
	}
	audit, ok := data.(auditReport)
	if !ok {
		return nil, fmt.Errorf("plan-remediation requires a single target")
	}
	return remediation.ForFinding(audit, findingID)
}

func (b *mcpBackend) VerifyRemediation(ctx context.Context, target, findingID, baselinePath string, opts mcp.ScanOptions) (any, error) {
	saved, err := baseline.Load(baselinePath)
	if err != nil {
		return nil, err
	}
	data, err := b.Audit(ctx, target, opts)
	if err != nil {
		return nil, err
	}
	after, ok := data.(auditReport)
	if !ok {
		return nil, fmt.Errorf("verify-remediation requires a single target")
	}
	before := auditReportFromBaseline(saved, after)
	return remediation.Verify(before, after, findingID), nil
}

func (b *mcpBackend) CompareAudits(ctx context.Context, beforeTarget, afterTarget string, opts mcp.ScanOptions) (any, error) {
	beforeData, err := b.Audit(ctx, beforeTarget, opts)
	if err != nil {
		return nil, err
	}
	afterData, err := b.Audit(ctx, afterTarget, opts)
	if err != nil {
		return nil, err
	}
	before, ok := beforeData.(auditReport)
	if !ok {
		return nil, fmt.Errorf("before target must resolve to one audit")
	}
	after, ok := afterData.(auditReport)
	if !ok {
		return nil, fmt.Errorf("after target must resolve to one audit")
	}
	return baseline.Compare(
		baseline.Capture(before, time.Now().UTC()),
		baseline.Capture(after, time.Now().UTC()),
	), nil
}

func (b *mcpBackend) auditOCI(ctx context.Context, target string, opts mcp.ScanOptions) (any, error) {
	collector := &source.OCICollector{AmmitVersion: version, Ruleset: scan.RULESET_VERSION}
	targets, err := collector.Resolve(ctx, target, source.ResolveOptions{})
	if err != nil {
		return nil, err
	}
	snap, err := collector.Collect(ctx, targets[0])
	if err != nil {
		return nil, err
	}
	return collectSnapshotAudit(snap, b.scanOptions(opts)), nil
}

func (b *mcpBackend) auditPodman(ctx context.Context, target string, opts mcp.ScanOptions) (any, error) {
	collector, err := source.NewPodmanCollector(b.podmanHost, docker.WithTimeout(b.timeout), version, scan.RULESET_VERSION)
	if err != nil {
		return nil, err
	}
	targets, err := collector.Resolve(ctx, strings.TrimPrefix(target, "podman://"), source.ResolveOptions{})
	if err != nil {
		return nil, err
	}
	snap, err := collector.Collect(ctx, targets[0])
	if err != nil {
		return nil, err
	}
	return collectSnapshotAudit(snap, b.scanOptions(opts)), nil
}

func (b *mcpBackend) auditCompose(ctx context.Context, target string, opts mcp.ScanOptions) (any, error) {
	collector := &source.ComposeCollector{AmmitVersion: version, Ruleset: scan.RULESET_VERSION}
	targets, err := collector.Resolve(ctx, target, source.ResolveOptions{Selector: opts.Selector})
	if err != nil {
		return nil, err
	}
	reports := make([]auditReport, 0, len(targets))
	for _, targetRef := range targets {
		snap, err := collector.Collect(ctx, targetRef)
		if err != nil {
			return nil, err
		}
		reports = append(reports, collectSnapshotAudit(snap, b.scanOptions(opts)))
	}
	if len(reports) == 1 {
		return reports[0], nil
	}
	aggregate := auditAllReport{
		Results: reports, Summary: map[string]int{}, Verdict: scan.VerdictWorthy,
		Coverage: snapshot.Coverage{
			Overall: snapshot.CoverageComplete, Confidence: snapshot.ConfidenceDefinitive,
		},
	}
	for _, result := range reports {
		aggregate.Summary = mergeSummaries(aggregate.Summary, &result.Summary)
		aggregate.Verdict = combineVerdicts(aggregate.Verdict, result.Verdict)
		aggregate.Coverage.Overall = lowerCoverageState(aggregate.Coverage.Overall, result.Coverage.Overall)
		aggregate.Coverage.Confidence = lowerSnapshotConfidence(aggregate.Coverage.Confidence, result.Coverage.Confidence)
		aggregate.Coverage.Domains = append(aggregate.Coverage.Domains, result.Coverage.Domains...)
		aggregate.Coverage.Unknowns = append(aggregate.Coverage.Unknowns, result.Coverage.Unknowns...)
		mergePolicy(&aggregate.Policy, result.Policy)
	}
	return aggregate, nil
}

func (b *mcpBackend) auditContainerd(ctx context.Context, target string, opts mcp.ScanOptions) (any, error) {
	collector := &source.ContainerdCollector{
		AmmitVersion: version, Ruleset: scan.RULESET_VERSION, Endpoint: opts.Endpoint,
	}
	targets, err := collector.Resolve(ctx, target, source.ResolveOptions{})
	if err != nil {
		return nil, err
	}
	results := make([]auditReport, 0, len(targets))
	for _, targetRef := range targets {
		snap, err := collector.Collect(ctx, targetRef)
		if err != nil {
			return nil, err
		}
		results = append(results, collectSnapshotAudit(snap, b.scanOptions(opts)))
	}
	if len(results) == 1 {
		return results[0], nil
	}
	return auditAllFromReports(results), nil
}

func (b *mcpBackend) auditKubernetes(ctx context.Context, target string, opts mcp.ScanOptions) (any, error) {
	collector := &source.KubernetesCollector{
		AmmitVersion: version, Ruleset: scan.RULESET_VERSION,
		Namespace: opts.Namespace, Context: opts.Context, Selector: opts.Selector,
		Kubeconfig: opts.Kubeconfig,
	}
	targets, err := collector.Resolve(ctx, target, source.ResolveOptions{})
	if err != nil {
		return nil, err
	}
	results := make([]auditReport, 0, len(targets))
	for _, targetRef := range targets {
		snap, err := collector.Collect(ctx, targetRef)
		if err != nil {
			return nil, err
		}
		results = append(results, collectSnapshotAudit(snap, b.scanOptions(opts)))
	}
	if len(results) == 1 {
		return results[0], nil
	}
	return auditAllFromReports(results), nil
}

func coverageFromAudit(audit auditReport) report.CoverageReport {
	unknown := len(audit.Coverage.Unknowns)
	for _, finding := range audit.Findings {
		if finding.Status == scan.StatusUnknown {
			unknown++
		}
	}
	return report.CoverageReport{
		Target: audit.Target, Source: audit.Source, Coverage: audit.Coverage,
		Verdict: audit.Verdict, Unknown: unknown,
	}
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
