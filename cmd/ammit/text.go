package main

import (
	"fmt"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/SNellerz/Ammit/internal/render"
)

// Text renderers. Each takes a collected report and writes human-readable
// output through the render package (whose writer may be redirected).

var severityOrder = map[string]int{"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "PASS": 5}

func renderLs(rep lsReport) error {
	if len(rep.Containers) == 0 {
		render.Println("No containers found.")
		return nil
	}
	w := tabwriter.NewWriter(render.Output(), 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, render.Bold("CONTAINER ID\tNAME\tIMAGE\tSTATE\tSTATUS"))
	for _, c := range rep.Containers {
		state := c.State
		if state == "running" {
			state = render.Green(state)
		} else {
			state = render.Dim(state)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.ID, c.Name, c.Image, state, c.Status)
	}
	return w.Flush()
}

func renderRules(rep rulesReport) error {
	w := tabwriter.NewWriter(render.Output(), 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tSEVERITY\tTITLE")
	for _, rule := range rep.Rules {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", rule.ID, rule.Name, render.Severity(string(rule.Severity)), rule.Title)
	}
	return w.Flush()
}

func renderExplanation(rule ruleCatalogEntry) error {
	render.Section(rule.ID + " — " + rule.Title)
	render.KV("Name", rule.Name)
	render.KV("Area", rule.Area)
	render.KV("Default severity", string(rule.Severity))
	render.KV("What it checks", rule.Description)
	render.KV("Why it matters", rule.Rationale)
	render.EndSection()

	render.Section("Remediation")
	render.Line(rule.Remediation.Text)
	if rule.Remediation.DockerRun != "" {
		render.KV("Docker run", rule.Remediation.DockerRun)
	}
	if rule.Remediation.Compose != "" {
		render.KV("Compose", rule.Remediation.Compose)
	}
	render.EndSection()

	if len(rule.References) > 0 {
		render.Section("References")
		for _, ref := range rule.References {
			render.Line(ref)
		}
		render.EndSection()
	}
	return nil
}

func renderHost(rep hostReport) {
	render.Section("Docker daemon")
	render.KV("Server version", orDash(rep.ServerVersion))
	render.KV("Operating system", orDash(rep.OperatingSystem))
	render.KV("Kernel", orDash(rep.KernelVersion))
	render.KV("Cgroup", fmt.Sprintf("%s (%s)", orDash(rep.CgroupVersion), orDash(rep.CgroupDriver)))
	render.KV("Default runtime", orDash(rep.DefaultRuntime))
	render.KV("Rootless", fmt.Sprintf("%t", rep.Rootless))
	render.KV("Live restore", fmt.Sprintf("%t", rep.LiveRestore))
	render.KV("Experimental", fmt.Sprintf("%t", rep.Experimental))
	render.EndSection()

	findings := append([]findingRow(nil), rep.Findings...)
	sort.SliceStable(findings, func(i, j int) bool {
		return severityOrder[strings.ToUpper(findings[i].Severity)] < severityOrder[strings.ToUpper(findings[j].Severity)]
	})
	render.Section("Security: Docker daemon posture")
	for _, f := range findings {
		render.Line(fmt.Sprintf("[%-8s] %s", render.Severity(f.Severity), render.Bold(f.Check)))
		if strings.ToUpper(f.Severity) != "PASS" {
			render.Line("    " + render.Dim(f.Detail))
		}
	}
	render.Line("")
	render.Line(fmt.Sprintf("Verdict: %s — %d devoured, %d high, %d medium, %d low, %d info",
		rep.Verdict, rep.Summary["CRITICAL"], rep.Summary["HIGH"], rep.Summary["MEDIUM"], rep.Summary["LOW"], rep.Summary["INFO"]))
	render.EndSection()

	if len(rep.Warnings) > 0 {
		render.Section("Daemon warnings")
		for _, warning := range rep.Warnings {
			render.Line(render.Yellow(warning))
		}
		render.EndSection()
	}
	renderPolicy(rep.Policy)
}

func renderConfig(rep configReport) {
	render.Section("Configuration: " + rep.Name)
	render.KV("Image", rep.Image)
	render.KV("Image ID", short(rep.ImageID, 24))
	render.KV("Created", rep.Created)
	render.KV("State", stateStr(rep))
	render.KV("Entrypoint", joinOr(rep.Entrypoint, "(image default)"))
	render.KV("Cmd", joinOr(rep.Cmd, "(image default)"))
	render.KV("Working dir", orDash(rep.WorkingDir))
	render.KV("User", orDash(rep.User))
	render.KV("Restart policy", orDash(rep.RestartPolicy))
	if rep.MemoryLimit > 0 {
		render.KV("Memory limit", render.Bytes(uint64(rep.MemoryLimit)))
	} else {
		render.KV("Memory limit", render.Dim("unlimited"))
	}
	if rep.NanoCPUs > 0 {
		render.KV("CPU limit", fmt.Sprintf("%.2f cpus", float64(rep.NanoCPUs)/1e9))
	} else {
		render.KV("CPU limit", render.Dim("unlimited"))
	}
	render.EndSection()

	if len(rep.Env) > 0 {
		render.Section("Environment")
		for _, e := range rep.Env {
			if strings.HasSuffix(e, "="+maskedMarker) {
				e = strings.TrimSuffix(e, maskedMarker) + render.Dim(maskedMarker)
			}
			render.Line(e)
		}
		render.EndSection()
	}

	if len(rep.Mounts) > 0 {
		render.Section("Mounts")
		for _, m := range rep.Mounts {
			rw := "ro"
			if m.RW {
				rw = "rw"
			}
			render.Line(fmt.Sprintf("%s -> %s (%s, %s)", orDash(m.Source), m.Destination, m.Type, rw))
		}
		render.EndSection()
	}

	if len(rep.CapAdd) > 0 || len(rep.CapDrop) > 0 {
		render.Section("Capabilities")
		if len(rep.CapAdd) > 0 {
			render.KV("Added", strings.Join(rep.CapAdd, ", "))
		}
		if len(rep.CapDrop) > 0 {
			render.KV("Dropped", strings.Join(rep.CapDrop, ", "))
		}
		render.EndSection()
	}
}

func renderNet(rep netReport) {
	render.Section("Networks")
	render.KV("Network mode", orDash(rep.NetworkMode))
	if len(rep.Networks) == 0 {
		render.Line(render.Dim("no attached networks"))
	}
	names := make([]string, 0, len(rep.Networks))
	for name := range rep.Networks {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		n := rep.Networks[name]
		render.KV(name, fmt.Sprintf("ip=%s/%d gw=%s mac=%s", orDash(n.IPAddress), n.IPPrefixLen, orDash(n.Gateway), orDash(n.MacAddress)))
	}
	if len(rep.PortBindings) > 0 {
		render.Line(render.Dim("port bindings:"))
		ports := make([]string, 0, len(rep.PortBindings))
		for port := range rep.PortBindings {
			ports = append(ports, port)
		}
		sort.Strings(ports)
		for _, port := range ports {
			binds := append([]portBindingRow(nil), rep.PortBindings[port]...)
			sort.SliceStable(binds, func(i, j int) bool {
				if binds[i].HostIP == binds[j].HostIP {
					return binds[i].HostPort < binds[j].HostPort
				}
				return binds[i].HostIP < binds[j].HostIP
			})
			for _, b := range binds {
				render.Line(fmt.Sprintf("  %s -> %s:%s", port, b.HostIP, b.HostPort))
			}
		}
	}
	render.EndSection()

	if rep.Traffic != nil {
		t := rep.Traffic
		render.Section("Live network traffic")
		render.KV("Received", fmt.Sprintf("%s  (%d errors, %d dropped)", render.Bytes(t.RxBytes), t.RxErrors, t.RxDropped))
		render.KV("Transmitted", fmt.Sprintf("%s  (%d errors, %d dropped)", render.Bytes(t.TxBytes), t.TxErrors, t.TxDropped))
		render.EndSection()
	}
}

func renderStats(rep statsReport) {
	if !rep.Running || rep.StatsMetrics == nil {
		render.Section("Live usage")
		render.Line(render.Dim(orDefault(rep.Reason, "no live stats available")))
		render.EndSection()
		return
	}
	m := rep.StatsMetrics
	render.Section("Live usage: " + rep.Name)
	render.KV("CPU", render.Bar(m.CPUPercent/100.0, 24)+fmt.Sprintf("  (%d cpus)", m.OnlineCPUs))
	if m.MemLimit > 0 {
		render.KV("Memory", render.Bar(m.MemPercent/100.0, 24)+fmt.Sprintf("  %s / %s", render.Bytes(m.MemUsage), render.Bytes(m.MemLimit)))
	} else {
		render.KV("Memory", fmt.Sprintf("%s (no limit)", render.Bytes(m.MemUsage)))
	}
	render.KV("Block I/O read", render.Bytes(m.BlkReadBytes))
	render.KV("Block I/O write", render.Bytes(m.BlkWriteBytes))
	render.KV("Net RX / TX", fmt.Sprintf("%s / %s", render.Bytes(m.NetRxBytes), render.Bytes(m.NetTxBytes)))
	render.EndSection()
}

func renderWatchTick(ts time.Time) {
	render.Println(render.Dim("updated " + ts.Format(time.RFC3339) + " (press Ctrl+C to stop)"))
}

func renderRecommend(rep recommendReport) {
	recs := append([]recommendationRow(nil), rep.Recommendations...)
	sort.SliceStable(recs, func(i, j int) bool {
		return severityOrder[strings.ToUpper(recs[i].Severity)] < severityOrder[strings.ToUpper(recs[j].Severity)]
	})
	render.Section("Recommendations")
	for _, r := range recs {
		render.Line(fmt.Sprintf("[%s] %s", render.Severity(r.Severity), render.Bold(r.Title)))
		render.Line("    " + render.Dim(r.Detail))
	}
	render.EndSection()
}

func renderScan(rep scanReport) {
	findings := append([]findingRow(nil), rep.ConfigFindings...)
	sort.SliceStable(findings, func(i, j int) bool {
		return severityOrder[strings.ToUpper(findings[i].Severity)] < severityOrder[strings.ToUpper(findings[j].Severity)]
	})
	render.Section("Security: configuration checks")
	for _, f := range findings {
		render.Line(fmt.Sprintf("[%-8s] %s", render.Severity(f.Severity), render.Bold(f.Check)))
		if strings.ToUpper(f.Severity) != "PASS" {
			render.Line("    " + render.Dim(f.Detail))
		}
	}
	c := rep.ConfigSummary
	render.Line("")
	render.Line(fmt.Sprintf("Verdict tally: %d devoured, %d high, %d medium, %d low",
		c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"]))
	render.EndSection()

	if !rep.CVEEnabled {
		renderPolicy(rep.Policy)
		return
	}
	render.Section("Security: image scan (trivy)")
	switch rep.CVEStatus {
	case "trivy_not_found":
		render.Line(render.Yellow("trivy not found on PATH - skipping CVE scan."))
		render.Line(render.Dim("Install trivy to enable, or use the ammit-trivy image, or omit --cve."))
	case "scan_failed":
		render.Line(render.Red("CVE scan failed: ") + rep.CVEError)
	default:
		render.Line(render.Dim("scanned " + rep.Image))
		var cves []findingRow
		if rep.CVEFindings != nil {
			cves = *rep.CVEFindings
		}
		if len(cves) == 0 {
			render.Line(render.Green("No Trivy findings found."))
		}
		cc := map[string]int{}
		if rep.CVESummary != nil {
			cc = *rep.CVESummary
		}
		render.Line(fmt.Sprintf("Trivy finding tally: %d devoured, %d high, %d medium, %d low",
			cc["CRITICAL"], cc["HIGH"], cc["MEDIUM"], cc["LOW"]))
		shown := 0
		for _, f := range cves {
			s := strings.ToUpper(f.Severity)
			if s != "CRITICAL" && s != "HIGH" {
				continue
			}
			if shown >= 25 {
				render.Line(render.Dim("... (truncated; run trivy directly for the full list)"))
				break
			}
			render.Line(fmt.Sprintf("[%-8s] %s - %s", render.Severity(f.Severity), f.Check, render.Dim(f.Detail)))
			shown++
		}
	}
	render.EndSection()
	renderPolicy(rep.Policy)
}

func renderScanAll(rep scanAllReport) {
	for _, result := range rep.Results {
		render.Section("Container: " + result.Name)
		renderScan(result)
		render.EndSection()
	}
	render.Section("Aggregate scan")
	render.KV("Containers", fmt.Sprintf("%d", len(rep.Results)))
	render.KV("Verdict", string(rep.Verdict))
	render.KV("Critical", fmt.Sprintf("%d", rep.Summary["CRITICAL"]))
	render.KV("High", fmt.Sprintf("%d", rep.Summary["HIGH"]))
	render.KV("Medium", fmt.Sprintf("%d", rep.Summary["MEDIUM"]))
	render.KV("Low", fmt.Sprintf("%d", rep.Summary["LOW"]))
	render.KV("Info", fmt.Sprintf("%d", rep.Summary["INFO"]))
	render.EndSection()
	renderPolicy(rep.Policy)
}

func renderAll(rep allReport) {
	renderConfig(rep.Config)
	renderNet(rep.Net)
	if rep.Stats != nil {
		renderStats(*rep.Stats)
	} else if rep.StatsError != "" {
		render.Section("Live usage")
		render.Line(render.Red("stats unavailable: ") + rep.StatsError)
		render.EndSection()
	}

	renderRecommend(rep.Recommend)
	renderScan(rep.Scan)
}

func renderPolicy(policy *policyReport) {
	if policy == nil {
		return
	}
	render.Section("Policy")
	render.KV("Fail on", policy.FailOn)
	render.KV("Result", policyResult(policy.Failed))
	render.EndSection()
}

func policyResult(failed bool) string {
	if failed {
		return render.Red("FAILED")
	}
	return render.Green("passed")
}

func stateStr(rep configReport) string {
	switch {
	case rep.Running:
		return render.Green(rep.State)
	case rep.OOMKilled:
		return render.Red(rep.State + " (OOM-killed)")
	default:
		return render.Dim(rep.State)
	}
}

func joinOr(parts []string, fallback string) string {
	if len(parts) == 0 {
		return render.Dim(fallback)
	}
	return strings.Join(parts, " ")
}

func orDash(s string) string {
	if s == "" {
		return render.Dim("-")
	}
	return s
}

func orDefault(s, fallback string) string {
	if s == "" {
		return fallback
	}
	return s
}

func short(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
