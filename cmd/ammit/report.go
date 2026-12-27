package main

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/inspect"
	"github.com/SNellerz/Ammit/internal/policy"
	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
)

// This file defines the typed payloads that back both the human-readable text
// output and the `data` field of the JSON envelope. Every command collects its
// report exactly once; renderers in text.go then format it.

// The local aliases preserve the existing collector and renderer vocabulary.

type containerRow = report.ContainerRow
type lsReport = report.LsReport
type mountRow = report.MountRow
type configReport = report.ConfigReport
type netEndpoint = report.NetEndpoint
type portBindingRow = report.PortBindingRow
type trafficReport = report.TrafficReport
type netReport = report.NetReport
type statsMetrics = report.StatsMetrics
type statsReport = report.StatsReport
type recommendationRow = report.RecommendationRow
type recommendReport = report.RecommendReport
type findingRow = report.FindingRow
type scanReport = report.ScanReport
type scanProvenance = report.ScanProvenance
type policyReport = report.PolicyReport
type scanAllReport = report.ScanAllReport
type hostReport = report.HostReport
type allReport = report.AllReport
type ruleCatalogEntry = report.RuleCatalogEntry
type rulesReport = report.RulesReport

func catalogRule(rule scan.Rule) ruleCatalogEntry {
	return ruleCatalogEntry{
		ID:          rule.ID,
		Name:        rule.Name,
		Title:       rule.Title,
		Area:        rule.Area,
		Severity:    rule.Severity,
		Description: rule.Description,
		Rationale:   rule.Rationale,
		References:  append([]string(nil), rule.References...),
		Remediation: rule.Remediation,
	}
}

func collectRules() rulesReport {
	registered := scan.Rules()
	rules := make([]ruleCatalogEntry, 0, len(registered))
	for _, rule := range registered {
		rules = append(rules, catalogRule(rule))
	}
	return rulesReport{Ruleset: scan.RULESET_VERSION, Rules: rules}
}

// session bundles the resolved target with a lazily taken, shared stats
// sample so that `all` (and the JSON envelope) hit the daemon only once.
type session struct {
	ctx         context.Context
	cli         *docker.Client
	ins         *docker.Inspection
	imageMaxAge time.Duration

	sampled bool
	metrics inspect.Metrics
	statErr error
}

func newSession(ctx context.Context, cli *docker.Client, ins *docker.Inspection, imageMaxAge ...time.Duration) *session {
	maxAge := 180 * 24 * time.Hour
	if len(imageMaxAge) > 0 && imageMaxAge[0] > 0 {
		maxAge = imageMaxAge[0]
	}
	return &session{ctx: ctx, cli: cli, ins: ins, imageMaxAge: maxAge}
}

// stats returns live metrics for a running container, sampling at most once
// per session. ok is false when the container is not running.
func (s *session) stats() (m inspect.Metrics, ok bool, err error) {
	if !s.ins.State.Running {
		return inspect.Metrics{}, false, nil
	}
	if !s.sampled {
		s.sampled = true
		st, err := s.cli.Stats(s.ctx, s.ins.ID)
		if err != nil {
			s.statErr = err
		} else {
			s.metrics = inspect.Compute(st)
		}
	}
	if s.statErr != nil {
		return inspect.Metrics{}, true, s.statErr
	}
	return s.metrics, true, nil
}

// resample discards the cached stats so the next stats() call hits the daemon.
func (s *session) resample() { s.sampled = false; s.statErr = nil }

func (s *session) name() string { return strings.TrimPrefix(s.ins.Name, "/") }

func collectLs(ctx context.Context, cli *docker.Client) (lsReport, error) {
	list, err := cli.List(ctx, true)
	if err != nil {
		return lsReport{}, &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
	}
	rep := lsReport{Containers: make([]containerRow, 0, len(list))}
	for _, c := range list {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		rep.Containers = append(rep.Containers, containerRow{
			ID:     shortID(c.ID),
			Name:   name,
			Image:  c.Image,
			State:  c.State,
			Status: c.Status,
			FullID: c.ID,
		})
	}
	return rep, nil
}

func (s *session) collectConfig() configReport {
	ins := s.ins
	env := make([]string, 0, len(ins.Config.Env))
	for _, e := range ins.Config.Env {
		env = append(env, maskSecret(e))
	}
	mounts := make([]mountRow, 0, len(ins.Mounts))
	for _, m := range ins.Mounts {
		mounts = append(mounts, mountRow{Type: m.Type, Source: m.Source, Destination: m.Destination, Mode: m.Mode, RW: m.RW})
	}
	return configReport{
		ID:              ins.ID,
		Name:            s.name(),
		Image:           ins.Config.Image,
		ImageID:         ins.Image,
		ImageDigest:     ins.Image,
		Created:         ins.Created,
		State:           ins.State.Status,
		Running:         ins.State.Running,
		OOMKilled:       ins.State.OOMKilled,
		Entrypoint:      nonNilStrings(ins.Config.Entrypoint),
		Cmd:             nonNilStrings(ins.Config.Cmd),
		WorkingDir:      ins.Config.WorkingDir,
		User:            ins.Config.User,
		RestartPolicy:   ins.HostConfig.RestartPolicy.Name,
		MemoryLimit:     ins.HostConfig.Memory,
		NanoCPUs:        ins.HostConfig.NanoCpus,
		Env:             env,
		Mounts:          mounts,
		CapAdd:          nonNilStrings(ins.HostConfig.CapAdd),
		CapDrop:         nonNilStrings(ins.HostConfig.CapDrop),
		ReadonlyRootfs:  ins.HostConfig.ReadonlyRootfs,
		SecurityOptions: nonNilStrings(ins.HostConfig.SecurityOpt),
	}
}

func nonNilStrings(values []string) []string {
	return append([]string{}, values...)
}

func (s *session) collectNet() netReport {
	ins := s.ins
	rep := netReport{
		NetworkMode:  ins.HostConfig.NetworkMode,
		Networks:     map[string]netEndpoint{},
		PortBindings: map[string][]portBindingRow{},
	}
	for name, n := range ins.NetworkSettings.Networks {
		rep.Networks[name] = netEndpoint{
			IPAddress:   n.IPAddress,
			Gateway:     n.Gateway,
			MacAddress:  n.MacAddress,
			NetworkID:   n.NetworkID,
			IPPrefixLen: n.IPPrefixLen,
		}
	}
	for port, binds := range ins.HostConfig.PortBindings {
		rows := make([]portBindingRow, 0, len(binds))
		for _, b := range binds {
			rows = append(rows, portBindingRow{HostIP: orAll(b.HostIP), HostPort: b.HostPort})
		}
		rep.PortBindings[port] = rows
	}
	if m, running, err := s.stats(); running && err == nil {
		rep.TrafficPresent = true
		rep.Traffic = &trafficReport{
			RxBytes: m.NetRxBytes, TxBytes: m.NetTxBytes,
			RxErrors: m.NetRxErrors, TxErrors: m.NetTxErrors,
			RxDropped: m.NetRxDropped, TxDropped: m.NetTxDropped,
		}
	}
	return rep
}

func (s *session) collectStats() (statsReport, error) {
	rep := statsReport{Name: s.name()}
	m, running, err := s.stats()
	if !running {
		rep.Reason = "container is not running; no live stats available"
		return rep, nil
	}
	if err != nil {
		return rep, &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
	}
	rep.Running = true
	rep.StatsMetrics = &statsMetrics{
		CPUPercent: m.CPUPercent, OnlineCPUs: m.OnlineCPUs,
		MemUsage: m.MemUsage, MemLimit: m.MemLimit, MemPercent: m.MemPercent,
		BlkReadBytes: m.BlkReadBytes, BlkWriteBytes: m.BlkWriteBytes,
		NetRxBytes: m.NetRxBytes, NetTxBytes: m.NetTxBytes,
		NetRxErrors: m.NetRxErrors, NetTxErrors: m.NetTxErrors,
		NetRxDropped: m.NetRxDropped, NetTxDropped: m.NetTxDropped,
	}
	return rep, nil
}

func (s *session) collectRecommend() recommendReport {
	m, running, err := s.stats()
	present := running && err == nil
	if !present {
		m = inspect.Metrics{}
	}
	recs := inspect.Recommend(s.ins, m)
	rep := recommendReport{StatsPresent: present, Recommendations: make([]recommendationRow, 0, len(recs))}
	for _, r := range recs {
		rep.Recommendations = append(rep.Recommendations, recommendationRow{Severity: r.Severity, Title: r.Title, Detail: r.Detail})
	}
	return rep
}

type scanRunOptions struct {
	WithCVE     bool
	MinSeverity scan.Severity
	IncludePass bool
	FailOn      scan.Severity
	Trivy       scan.TrivyOptions
	Policy      *policy.Policy
}

func (s *session) collectScan(opts scanRunOptions) scanReport {
	var daemonInfo *docker.Info
	if value, err := s.cli.Info(s.ctx); err == nil {
		daemonInfo = value
	}
	var image *docker.ImageInspection
	if s.ins.Image != "" {
		if value, err := s.cli.ImageInspect(s.ctx, s.ins.Image); err == nil {
			image = value
		}
	}
	report := scan.Run(&scan.Target{Inspection: s.ins, Info: daemonInfo, Image: image}, scan.RunOptions{
		IncludePass: opts.IncludePass, ImageMaxAge: s.imageMaxAge,
	})
	activeFindings, findings := applyPolicy(s.name(), report.Findings, opts)
	rep := scanReport{
		Name:        s.name(),
		ContainerID: s.ins.ID,
		Image:       s.ins.Config.Image,
		ImageID:     s.ins.Image,
		Ruleset:     report.Ruleset,
		Verdict:     verdictForReports(scan.VerdictWorthy, activeFindings),
		Policy:      policyForFindings(opts.FailOn, activeFindings),
		Provenance: scanProvenance{
			ContainerID: s.ins.ID, ImageID: s.ins.Image, ImageRef: s.ins.Config.Image,
			APIVersion: s.cli.APIVersion(), AmmitVersion: version,
			RulesetVersion: report.Ruleset, ScannedAt: time.Now().UTC().Format(time.RFC3339),
		},
		ConfigFindings: toFindingRows(findings),
		ConfigSummary:  scan.Summarise(findings),
		CVEEnabled:     opts.WithCVE,
	}
	if daemonInfo != nil {
		rep.Provenance.DaemonVersion = daemonInfo.ServerVersion
	}

	if !opts.WithCVE {
		return rep
	}
	if !scan.TrivyAvailable() {
		rep.CVEStatus = "trivy_not_found"
		return rep
	}
	rep.Provenance.TrivyVersion = scan.TrivyVersion(s.ctx, opts.Trivy.Timeout)
	imageID := s.ins.Image
	if imageID == "" {
		imageID = s.ins.Config.Image
	}
	cves, err := scan.CVEs(s.ctx, imageID, opts.Trivy)
	if err != nil {
		rep.CVEStatus = "scan_failed"
		rep.CVEError = err.Error()
		return rep
	}
	activeCVEs, cves := applyPolicy(s.name(), cves, opts)
	rows := toFindingRows(cves)
	summary := scan.Summarise(cves)
	rep.CVEStatus = "ok"
	rep.CVEFindings = &rows
	rep.CVESummary = &summary
	rep.Verdict = verdictForReports(rep.Verdict, activeCVEs)
	mergePolicy(&rep.Policy, policyForFindings(opts.FailOn, activeCVEs))
	return rep
}

func collectScanAll(ctx context.Context, cli *docker.Client, imageMaxAge time.Duration, opts scanRunOptions) (scanAllReport, error) {
	list, err := cli.List(ctx, true)
	if err != nil {
		return scanAllReport{}, &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
	}
	sort.SliceStable(list, func(i, j int) bool {
		ni, nj := firstContainerName(list[i].Names), firstContainerName(list[j].Names)
		if ni == nj {
			return list[i].ID < list[j].ID
		}
		return ni < nj
	})
	rep := scanAllReport{Results: make([]scanReport, 0, len(list)), Summary: map[string]int{}, Verdict: scan.VerdictWorthy}
	for _, item := range list {
		ins, err := cli.Inspect(ctx, item.ID)
		if err != nil {
			return scanAllReport{}, &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
		}
		result := newSession(ctx, cli, ins, imageMaxAge).collectScan(opts)
		rep.Results = append(rep.Results, result)
		for severity, count := range result.ConfigSummary {
			rep.Summary[severity] += count
		}
		if result.CVESummary != nil {
			for severity, count := range *result.CVESummary {
				rep.Summary[severity] += count
			}
		}
		if result.Verdict == scan.VerdictDevoured {
			rep.Verdict = scan.VerdictDevoured
		} else if result.Verdict == scan.VerdictWeighed && rep.Verdict == scan.VerdictWorthy {
			rep.Verdict = scan.VerdictWeighed
		}
	}
	return rep, nil
}

func collectHost(ctx context.Context, cli *docker.Client, imageMaxAge time.Duration, opts scanRunOptions) (hostReport, error) {
	info, err := cli.Info(ctx)
	if err != nil {
		return hostReport{}, &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
	}
	result := scan.Run(&scan.Target{Info: info}, scan.RunOptions{
		IncludePass: opts.IncludePass, ImageMaxAge: imageMaxAge,
	})
	activeFindings, findings := applyPolicy("host", result.Findings, opts)
	rootless := false
	for _, option := range info.SecurityOptions {
		if strings.Contains(strings.ToLower(option), "name=rootless") {
			rootless = true
			break
		}
	}
	return hostReport{
		ServerVersion: info.ServerVersion, OperatingSystem: info.OperatingSystem, KernelVersion: info.KernelVersion,
		CgroupVersion: info.CgroupVersion, CgroupDriver: info.CgroupDriver, DefaultRuntime: info.DefaultRuntime,
		LiveRestore: info.LiveRestoreEnabled, Rootless: rootless, Experimental: info.ExperimentalBuild,
		SecurityOptions: nonNilStrings(info.SecurityOptions), Warnings: nonNilStrings(info.Warnings), Ruleset: result.Ruleset,
		Verdict:  verdictForReports(scan.VerdictWorthy, activeFindings),
		Findings: toFindingRows(findings), Summary: scan.Summarise(findings),
		Policy: policyForFindings(opts.FailOn, activeFindings),
	}, nil
}

func (s *session) collectAll(opts scanRunOptions) allReport {
	rep := allReport{
		Config:    s.collectConfig(),
		Net:       s.collectNet(),
		Recommend: s.collectRecommend(),
		Scan:      s.collectScan(opts),
	}
	stats, err := s.collectStats()
	if err != nil {
		rep.StatsError = err.Error()
	} else {
		rep.Stats = &stats
	}
	return rep
}

func filterFindings(findings []scan.Finding, min scan.Severity) []scan.Finding {
	if min == "" {
		return findings
	}
	filtered := make([]scan.Finding, 0, len(findings))
	for _, finding := range findings {
		if finding.Severity.Rank() >= min.Rank() {
			filtered = append(filtered, finding)
		}
	}
	return filtered
}

func applyPolicy(target string, findings []scan.Finding, opts scanRunOptions) (active, visible []scan.Finding) {
	if opts.Policy != nil {
		findings = opts.Policy.Apply(target, findings, time.Now().UTC())
	}
	return findings, filterFindings(findings, opts.MinSeverity)
}

func verdictForReports(current scan.Verdict, findings []scan.Finding) scan.Verdict {
	for _, finding := range findings {
		if finding.Status != scan.StatusFail && finding.Status != scan.StatusError {
			continue
		}
		if finding.Severity == scan.SeverityCritical {
			return scan.VerdictDevoured
		}
		if current == scan.VerdictWorthy {
			current = scan.VerdictWeighed
		}
	}
	return current
}

func policyForFindings(failOn scan.Severity, findings []scan.Finding) *policyReport {
	if failOn == "" {
		return nil
	}
	failed := false
	for _, finding := range findings {
		if finding.Status == scan.StatusFail && finding.Severity.Rank() >= failOn.Rank() {
			failed = true
			break
		}
	}
	return &policyReport{FailOn: string(failOn), Failed: failed}
}

func mergePolicy(current **policyReport, next *policyReport) {
	if next == nil {
		return
	}
	if *current == nil {
		*current = next
		return
	}
	(*current).Failed = (*current).Failed || next.Failed
}

func firstContainerName(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return strings.TrimPrefix(names[0], "/")
}

func toFindingRows(findings []scan.Finding) []findingRow {
	rows := make([]findingRow, 0, len(findings))
	for _, f := range findings {
		severity := string(f.Severity)
		if f.Status == scan.StatusPass {
			severity = "PASS"
		}
		rows = append(rows, findingRow{
			ID:          f.ID,
			Name:        f.Name,
			Severity:    severity,
			Status:      f.Status,
			Check:       f.Title,
			Detail:      f.Detail,
			Evidence:    f.Evidence,
			Remediation: f.Remediation,
			References:  f.References,
			Suppression: f.Suppression,
		})
	}
	return rows
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func orAll(ip string) string {
	if ip == "" {
		return "0.0.0.0"
	}
	return ip
}

// resolveInspection maps a user-supplied target to a full inspection,
// translating client errors into stable application error codes.
func resolveInspection(ctx context.Context, cli *docker.Client, target string) (*docker.Inspection, error) {
	if target == "" {
		return nil, &appError{Code: errTargetRequired, Message: "this command needs a target container (name or ID); try 'ammit ls'"}
	}
	sum, err := cli.Resolve(ctx, target)
	if err != nil {
		switch {
		case errors.Is(err, docker.ErrAmbiguous):
			return nil, &appError{Code: errTargetAmbiguous, Message: err.Error(), Cause: err}
		case errors.Is(err, docker.ErrNotFound):
			return nil, &appError{Code: errTargetNotFound, Message: err.Error(), Cause: err}
		default:
			return nil, &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
		}
	}
	ins, err := cli.Inspect(ctx, sum.ID)
	if err != nil {
		if errors.Is(err, docker.ErrNotFound) {
			return nil, &appError{Code: errTargetNotFound, Message: err.Error(), Cause: err}
		}
		return nil, &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
	}
	return ins, nil
}
