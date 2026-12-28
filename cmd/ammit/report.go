package main

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/attackpath"
	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/inspect"
	"github.com/SNellerz/Ammit/internal/policy"
	"github.com/SNellerz/Ammit/internal/report"
	"github.com/SNellerz/Ammit/internal/scan"
	"github.com/SNellerz/Ammit/internal/secrets"
	"github.com/SNellerz/Ammit/internal/snapshot"
	"github.com/SNellerz/Ammit/internal/source"
	"github.com/SNellerz/Ammit/internal/standards"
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
type standardsReport = report.StandardsReport
type auditReport = report.AuditReport
type auditAllReport = report.AuditAllReport
type aiReport = report.AIReport
type aiAllReport = report.AIAllReport
type attackPathReport = report.AttackPathReport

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
		Inputs:      append([]scan.InputRequirement(nil), rule.Inputs...),
		Standards:   append([]standards.Mapping(nil), rule.Standards...),
		Sources:     rule.SourceNames(),
	}
}

func collectStandards() standardsReport {
	rules := scan.Rules()
	result := standardsReport{Standards: []report.StandardsEntry{}, Unmapped: []string{}}
	for _, rule := range rules {
		if len(rule.Standards) == 0 {
			result.Unmapped = append(result.Unmapped, rule.ID)
			continue
		}
		result.Standards = append(result.Standards, report.StandardsEntry{
			RuleID: rule.ID, RuleName: rule.Name,
			Mappings: append([]standards.Mapping(nil), rule.Standards...),
		})
	}
	return result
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
	// Masked as one command line so a flag split from its value between the
	// entrypoint and the arguments is still recognised.
	command := secrets.MaskArgs(append(append([]string{}, ins.Config.Entrypoint...), ins.Config.Cmd...))
	entrypoint := len(ins.Config.Entrypoint)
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
		Entrypoint:      command[:entrypoint:entrypoint],
		Cmd:             command[entrypoint:],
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
	ImageMaxAge time.Duration // snapshot audits only; live scans use the session
}

func (s *session) collectScan(opts scanRunOptions) scanReport {
	rep, _, _ := s.collectScanDetailed(opts)
	return rep
}

// collectScanDetailed also returns the findings as evaluated, before policy and
// severity filtering, and the evidence snapshot they came from.
func (s *session) collectScanDetailed(opts scanRunOptions) (scanReport, []scan.Finding, snapshot.Snapshot) {
	var daemonInfo *docker.Info
	var daemonErr error
	if value, err := s.cli.Info(s.ctx); err == nil {
		daemonInfo = value
	} else {
		daemonErr = err
	}
	var image *docker.ImageInspection
	var imageErr error
	if s.ins.Image != "" {
		if value, err := s.cli.ImageInspect(s.ctx, s.ins.Image); err == nil {
			image = value
		} else {
			imageErr = err
		}
	}
	report := scan.Run(&scan.Target{
		Inspection: s.ins, Info: daemonInfo, Image: image, Workload: source.DockerWorkload(s.ins),
	}, scan.RunOptions{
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

	raw := report.Findings
	if !opts.WithCVE {
		return rep, raw, s.auditSnapshot(daemonInfo, daemonErr, image, imageErr, rep.Provenance.ScannedAt)
	}
	if !scan.TrivyAvailable() {
		rep.CVEStatus = "trivy_not_found"
		return rep, raw, s.auditSnapshot(daemonInfo, daemonErr, image, imageErr, rep.Provenance.ScannedAt)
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
		return rep, raw, s.auditSnapshot(daemonInfo, daemonErr, image, imageErr, rep.Provenance.ScannedAt)
	}
	raw = append(raw, cves...)
	activeCVEs, cves := applyPolicy(s.name(), cves, opts)
	rows := toFindingRows(cves)
	summary := scan.Summarise(cves)
	rep.CVEStatus = "ok"
	rep.CVEFindings = &rows
	rep.CVESummary = &summary
	rep.Verdict = verdictForReports(rep.Verdict, activeCVEs)
	mergePolicy(&rep.Policy, policyForFindings(opts.FailOn, activeCVEs))
	return rep, raw, s.auditSnapshot(daemonInfo, daemonErr, image, imageErr, rep.Provenance.ScannedAt)
}

func (s *session) auditSnapshot(info *docker.Info, infoErr error, image *docker.ImageInspection, imageErr error, scannedAt string) snapshot.Snapshot {
	collectedAt, err := time.Parse(time.RFC3339, scannedAt)
	if err != nil {
		collectedAt = time.Now().UTC()
	}
	return source.ConvertDocker(s.ins, info, image, source.DockerConvertOptions{
		Target: snapshot.TargetRef{
			Kind: snapshot.SourceDocker, URI: "docker://" + s.ins.ID, Name: s.name(),
		},
		APIVersion: s.cli.APIVersion(), AmmitVersion: version, Ruleset: scan.RULESET_VERSION,
		InfoError: infoErr, ImageError: imageErr, CollectedAt: collectedAt,
	})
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

func (s *session) collectAudit(opts scanRunOptions) auditReport {
	scanned, raw, snap := s.collectScanDetailed(opts)
	active, visible := applyPolicy(s.name(), withUnknowns(raw, snap), opts)
	return auditReport{
		Target: snap.Target.URI, Source: snap.Target.Kind, Name: scanned.Name,
		ContainerID: scanned.ContainerID, Image: scanned.Image, ImageID: scanned.ImageID,
		Ruleset: scanned.Ruleset, Verdict: verdictForReports(scan.VerdictWorthy, active), Coverage: snap.Coverage,
		Provenance: scanned.Provenance, Policy: policyForFindings(opts.FailOn, active),
		Findings: toFindingRows(visible), AllFindings: toFindingRows(active),
		Summary: scan.Summarise(visible), AttackPaths: attackpath.Build(snap, active).Paths,
		CVEStatus: scanned.CVEStatus, CVEError: scanned.CVEError,
	}
}

// withUnknowns replaces the results of rules that lacked evidence with unknown
// findings.
func withUnknowns(findings []scan.Finding, snap snapshot.Snapshot) []scan.Finding {
	unknowns := scan.UnknownFindings(snap)
	unknownIDs := make(map[string]bool, len(unknowns))
	for _, unknown := range unknowns {
		unknownIDs[unknown.ID] = true
	}
	out := make([]scan.Finding, 0, len(findings)+len(unknowns))
	for _, finding := range findings {
		if !unknownIDs[finding.ID] {
			out = append(out, finding)
		}
	}
	return append(out, unknowns...)
}

func collectSnapshotAudit(snap snapshot.Snapshot, opts scanRunOptions) auditReport {
	inspection := &docker.Inspection{}
	inspection.ID = snap.Target.URI
	inspection.Name = "/" + snap.Target.Name
	inspection.State.Status = "image"
	var image *docker.ImageInspection
	if snap.Workload != nil {
		if snap.Workload.Identity != "" {
			inspection.ID = snap.Workload.Identity
		}
		inspection.Config.Image = snap.Workload.ImageRef
		inspection.Config.User = snap.Workload.User
		inspection.Image = snap.Workload.ImageID
		inspection.State.Status = snap.Workload.State
		inspection.Config.Env = append([]string(nil), snapshotEnvironment(snap.Workload.Environment)...)
		inspection.HostConfig.Privileged = snap.Workload.Privileged
		inspection.HostConfig.ReadonlyRootfs = snap.Workload.ReadonlyRootFS
		inspection.HostConfig.CapAdd = append([]string(nil), snap.Workload.CapabilitiesAdd...)
		inspection.HostConfig.CapDrop = append([]string(nil), snap.Workload.CapabilitiesDrop...)
		inspection.HostConfig.SecurityOpt = append([]string(nil), snap.Workload.SecurityOptions...)
		inspection.AppArmorProfile = snap.Workload.AppArmorProfile
		inspection.HostConfig.MaskedPaths = append([]string(nil), snap.Workload.MaskedPaths...)
		inspection.HostConfig.ReadonlyPaths = append([]string(nil), snap.Workload.ReadonlyPaths...)
		inspection.MaskedPaths = append([]string(nil), snap.Workload.MaskedPaths...)
		inspection.ReadonlyPaths = append([]string(nil), snap.Workload.ReadonlyPaths...)
		inspection.HostConfig.ExtraHosts = append([]string(nil), snap.Workload.ExtraHosts...)
		inspection.HostConfig.PublishAllPorts = snap.Workload.PublishAllPorts
		inspection.HostConfig.LogConfig.Type = snap.Workload.LogDriver
		inspection.HostConfig.Runtime = snap.Workload.Runtime
		inspection.HostConfig.Sysctls = copyStringMap(snap.Workload.Sysctls)
		inspection.HostConfig.OomKillDisable = snap.Workload.OOMKillDisable
		inspection.HostConfig.NetworkMode = snap.Workload.Namespaces["network"]
		inspection.HostConfig.PidMode = snap.Workload.Namespaces["pid"]
		inspection.HostConfig.IpcMode = snap.Workload.Namespaces["ipc"]
		inspection.HostConfig.UTSMode = snap.Workload.Namespaces["uts"]
		inspection.HostConfig.UsernsMode = snap.Workload.Namespaces["user"]
		inspection.HostConfig.CgroupnsMode = snap.Workload.Namespaces["cgroup"]
		inspection.HostConfig.Memory = snap.Workload.Resources.MemoryBytes
		inspection.HostConfig.NanoCpus = snap.Workload.Resources.NanoCPUs
		inspection.HostConfig.PidsLimit = snap.Workload.Resources.PIDs
		inspection.HostConfig.PortBindings = make(map[string][]docker.PortBinding, len(snap.Workload.Ports))
		for _, port := range snap.Workload.Ports {
			if port.Host == "" {
				continue
			}
			inspection.HostConfig.PortBindings[port.Container] = append(
				inspection.HostConfig.PortBindings[port.Container],
				docker.PortBinding{HostIP: port.HostIP, HostPort: port.Host},
			)
		}
		inspection.Mounts = make([]struct {
			Type        string `json:"Type"`
			Source      string `json:"Source"`
			Destination string `json:"Destination"`
			Mode        string `json:"Mode"`
			RW          bool   `json:"RW"`
			Propagation string `json:"Propagation"`
		}, 0, len(snap.Workload.Mounts))
		for _, mount := range snap.Workload.Mounts {
			inspection.Mounts = append(inspection.Mounts, struct {
				Type        string `json:"Type"`
				Source      string `json:"Source"`
				Destination string `json:"Destination"`
				Mode        string `json:"Mode"`
				RW          bool   `json:"RW"`
				Propagation string `json:"Propagation"`
			}{
				Type: mount.Type, Source: mount.Source, Destination: mount.Destination,
				Mode: mount.Mode, RW: !mount.ReadOnly, Propagation: mount.Propagation,
			})
		}
		inspection.HostConfig.Devices = make([]struct {
			PathOnHost        string `json:"PathOnHost"`
			PathInContainer   string `json:"PathInContainer"`
			CgroupPermissions string `json:"CgroupPermissions"`
		}, 0, len(snap.Workload.Devices))
		for _, device := range snap.Workload.Devices {
			if device.HostPath == "" {
				continue // A cgroup rule, evaluated by AMMIT-DEV-005.
			}
			inspection.HostConfig.Devices = append(inspection.HostConfig.Devices, struct {
				PathOnHost        string `json:"PathOnHost"`
				PathInContainer   string `json:"PathInContainer"`
				CgroupPermissions string `json:"CgroupPermissions"`
			}{
				PathOnHost: device.HostPath, PathInContainer: device.ContainerPath,
				CgroupPermissions: device.Permissions,
			})
		}
	}
	if snap.Image != nil {
		image = &docker.ImageInspection{
			ID: snap.Image.ID, RepoDigests: append([]string(nil), snap.Image.RepoDigests...),
			Created: snap.Image.Created, Architecture: snap.Image.Architecture, Os: snap.Image.OS,
		}
		image.Config.User = snap.Image.User
		image.Config.Env = append([]string(nil), snap.Image.Environment...)
		image.Config.Labels = copyStringMap(snap.Image.Labels)
	}
	result := scan.Run(&scan.Target{
		Inspection: inspection, Info: snapshotInfo(snap.Host), Image: image,
		Source: snap.Target.Kind, Workload: snap.Workload,
	}, scan.RunOptions{
		IncludePass: opts.IncludePass, ImageMaxAge: opts.ImageMaxAge, Now: snap.Provenance.CollectedAt,
	})
	active, visible := applyPolicy(snap.Target.Name, withUnknowns(result.Findings, snap), opts)
	verdict := verdictForReports(scan.VerdictWorthy, active)
	paths := attackpath.Build(snap, active).Paths
	return auditReport{
		Target: snap.Target.URI, Source: snap.Target.Kind, Name: snap.Target.Name,
		ContainerID: inspection.ID, Image: inspection.Config.Image, ImageID: inspection.Image,
		Ruleset: result.Ruleset, Verdict: verdict, Coverage: snap.Coverage,
		Provenance: scanProvenance{
			ContainerID: inspection.ID, ImageID: inspection.Image, ImageRef: inspection.Config.Image,
			DaemonVersion: snapshotDaemonVersion(snap), APIVersion: snap.Provenance.APIVersion,
			AmmitVersion: snap.Provenance.AmmitVersion, RulesetVersion: result.Ruleset,
			ScannedAt: snap.Provenance.CollectedAt.UTC().Format(time.RFC3339),
		},
		Policy: policyForFindings(opts.FailOn, active), Findings: toFindingRows(visible),
		AllFindings: toFindingRows(active),
		Summary:     scan.Summarise(visible), AttackPaths: paths,
	}
}

func snapshotDaemonVersion(snap snapshot.Snapshot) string {
	if snap.Host != nil {
		return snap.Host.ServerVersion
	}
	return ""
}

// snapshotInfo restores the host facts that container rules compare against.
func snapshotInfo(host *snapshot.Host) *docker.Info {
	if host == nil {
		return nil
	}
	runtimes := make(map[string]docker.Runtime, len(host.Runtimes))
	for name, path := range host.Runtimes {
		runtimes[name] = docker.Runtime{Path: path}
	}
	return &docker.Info{
		SecurityOptions: append([]string(nil), host.SecurityOptions...),
		DefaultRuntime:  host.DefaultRuntime, Runtimes: runtimes,
	}
}

func snapshotEnvironment(values []snapshot.EnvironmentValue) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, value.Key+"="+value.Value)
	}
	return out
}

func copyStringMap(values map[string]string) map[string]string {
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func collectAuditAll(ctx context.Context, cli *docker.Client, imageMaxAge time.Duration, opts scanRunOptions) (auditAllReport, error) {
	list, err := cli.List(ctx, true)
	if err != nil {
		return auditAllReport{}, &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
	}
	sort.SliceStable(list, func(i, j int) bool {
		ni, nj := firstContainerName(list[i].Names), firstContainerName(list[j].Names)
		if ni == nj {
			return list[i].ID < list[j].ID
		}
		return ni < nj
	})
	rep := auditAllReport{
		Results: make([]auditReport, 0, len(list)), Summary: map[string]int{},
		Verdict: scan.VerdictWorthy,
		Coverage: snapshot.Coverage{
			Overall: snapshot.CoverageComplete, Confidence: snapshot.ConfidenceDefinitive,
		},
	}
	for _, item := range list {
		ins, err := cli.Inspect(ctx, item.ID)
		if err != nil {
			return auditAllReport{}, &appError{Code: errDockerAPI, Message: err.Error(), Cause: err}
		}
		result := newSession(ctx, cli, ins, imageMaxAge).collectAudit(opts)
		rep.Results = append(rep.Results, result)
		for severity, count := range result.Summary {
			rep.Summary[severity] += count
		}
		rep.Verdict = combineVerdicts(rep.Verdict, result.Verdict)
		rep.Coverage.Overall = lowerCoverageState(rep.Coverage.Overall, result.Coverage.Overall)
		rep.Coverage.Confidence = lowerSnapshotConfidence(rep.Coverage.Confidence, result.Coverage.Confidence)
		rep.Coverage.Domains = append(rep.Coverage.Domains, result.Coverage.Domains...)
		rep.Coverage.Unknowns = append(rep.Coverage.Unknowns, result.Coverage.Unknowns...)
		mergePolicy(&rep.Policy, result.Policy)
	}
	return rep, nil
}

func mergeSummaries(values map[string]int, extra *map[string]int) map[string]int {
	out := make(map[string]int, len(values))
	for key, count := range values {
		out[key] += count
	}
	if extra != nil {
		for key, count := range *extra {
			out[key] += count
		}
	}
	return out
}

func combineVerdicts(current, candidate scan.Verdict) scan.Verdict {
	if current == scan.VerdictDevoured || candidate == scan.VerdictDevoured {
		return scan.VerdictDevoured
	}
	if current == scan.VerdictWeighed || candidate == scan.VerdictWeighed {
		return scan.VerdictWeighed
	}
	return scan.VerdictWorthy
}

func lowerCoverageState(current, candidate snapshot.CoverageState) snapshot.CoverageState {
	rank := func(value snapshot.CoverageState) int {
		switch value {
		case snapshot.CoverageComplete:
			return 4
		case snapshot.CoveragePartial:
			return 3
		case snapshot.CoverageNotRequested:
			return 2
		default:
			return 1
		}
	}
	if rank(candidate) < rank(current) {
		return candidate
	}
	return current
}

func lowerSnapshotConfidence(current, candidate snapshot.Confidence) snapshot.Confidence {
	rank := func(value snapshot.Confidence) int {
		switch value {
		case snapshot.ConfidenceDefinitive:
			return 4
		case snapshot.ConfidenceHigh:
			return 3
		case snapshot.ConfidenceMedium:
			return 2
		default:
			return 1
		}
	}
	if rank(candidate) < rank(current) {
		return candidate
	}
	return current
}

func auditAIReport(rep auditReport) aiReport {
	findings := make([]report.AIFinding, 0, len(rep.Findings))
	failing := make([]report.AIFinding, 0, len(rep.Findings))
	for _, finding := range rep.Findings {
		if finding.Status == scan.StatusPass {
			continue
		}
		severity := scan.NormalizeSeverity(finding.Severity)
		fix := ""
		if finding.Remediation != nil {
			fix = finding.Remediation.Text
		}
		item := report.AIFinding{
			ID: finding.ID, Severity: severity, Status: finding.Status,
			Why: finding.Detail, Evidence: finding.Evidence, Fix: fix,
			Confidence: rep.Coverage.Confidence,
		}
		findings = append(findings, item)
		if finding.Status == scan.StatusFail {
			failing = append(failing, item)
		}
	}
	// Suggest the most severe failures first.
	sort.SliceStable(failing, func(i, j int) bool {
		return failing[i].Severity.Rank() > failing[j].Severity.Rank()
	})
	actions := make([]report.AINextAction, 0, 3)
	seenActions := map[string]bool{}
	for _, finding := range failing {
		if !seenActions[finding.ID] && len(actions) < 3 {
			actions = append(actions, report.AINextAction{
				Tool:      "explain-rule",
				Arguments: map[string]any{"id": finding.ID},
			})
			seenActions[finding.ID] = true
		}
	}
	return aiReport{
		SchemaVersion: "1", Tool: appName, Command: "audit", Target: rep.Target, Source: rep.Source,
		Verdict: rep.Verdict, Coverage: rep.Coverage.Overall, Confidence: rep.Coverage.Confidence,
		Findings: findings, Unknowns: append([]snapshot.Observation(nil), rep.Coverage.Unknowns...),
		Policy: rep.Policy, NextActions: actions, AttackPaths: append([]attackpath.Path(nil), rep.AttackPaths...),
	}
}

func auditAllFromReports(results []auditReport) auditAllReport {
	aggregate := auditAllReport{
		Results: results, Summary: map[string]int{}, Verdict: scan.VerdictWorthy,
		Coverage: snapshot.Coverage{
			Overall: snapshot.CoverageComplete, Confidence: snapshot.ConfidenceDefinitive,
		},
	}
	for _, result := range results {
		aggregate.Summary = mergeSummaries(aggregate.Summary, &result.Summary)
		aggregate.Verdict = combineVerdicts(aggregate.Verdict, result.Verdict)
		aggregate.Coverage.Overall = lowerCoverageState(aggregate.Coverage.Overall, result.Coverage.Overall)
		aggregate.Coverage.Confidence = lowerSnapshotConfidence(aggregate.Coverage.Confidence, result.Coverage.Confidence)
		aggregate.Coverage.Domains = append(aggregate.Coverage.Domains, result.Coverage.Domains...)
		aggregate.Coverage.Unknowns = append(aggregate.Coverage.Unknowns, result.Coverage.Unknowns...)
		mergePolicy(&aggregate.Policy, result.Policy)
	}
	return aggregate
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
	// Audit reports name Docker targets docker://<id>.
	target = strings.TrimPrefix(target, "docker://")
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
