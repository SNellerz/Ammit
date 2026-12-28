package scan

func init() {
	registerRule(namespaceRule(
		"AMMIT-NS-001", "host_pid_namespace", "Host PID namespace", SeverityHigh,
		"Shares the host PID namespace; it can see and signal host processes.",
		func(ins *Target) (string, bool) {
			return modeValue(ins, funcModePID)
		},
		"CIS Docker Benchmark 1.7, 5.16",
		"Use a private PID namespace.",
		"remove --pid=host",
	))
	registerRule(namespaceRule(
		"AMMIT-NS-002", "host_ipc_namespace", "Host IPC namespace", SeverityMedium,
		"Shares host IPC and can access host shared memory.",
		func(ins *Target) (string, bool) { return modeValue(ins, funcModeIPC) },
		"CIS Docker Benchmark 1.7, 5.17",
		"Use a private IPC namespace.",
		"remove --ipc=host",
	))
	registerRule(namespaceRule(
		"AMMIT-NS-003", "host_uts_namespace", "Host UTS namespace", SeverityLow,
		"Shares the host UTS namespace and can change the host hostname.",
		func(ins *Target) (string, bool) { return modeValue(ins, funcModeUTS) },
		"CIS Docker Benchmark 1.7, 5.21",
		"Use a private UTS namespace.",
		"remove --uts=host",
	))
}

const (
	funcModePID = iota
	funcModeIPC
	funcModeUTS
)

func modeValue(target *Target, mode int) (string, bool) {
	if target == nil || target.Inspection == nil {
		return "", false
	}
	switch mode {
	case funcModePID:
		return target.Inspection.HostConfig.PidMode, target.Inspection.HostConfig.PidMode == "host"
	case funcModeIPC:
		return target.Inspection.HostConfig.IpcMode, target.Inspection.HostConfig.IpcMode == "host"
	default:
		return target.Inspection.HostConfig.UTSMode, target.Inspection.HostConfig.UTSMode == "host"
	}
}

func namespaceRule(id, name, title string, severity Severity, detail string, evaluate func(*Target) (string, bool), reference, fix, dockerRun string) Rule {
	return Rule{
		ID: id, Name: name, Title: title, Area: "NS", Severity: severity,
		Description: "Checks for sharing a host namespace.",
		Rationale:   "Host namespace sharing weakens container isolation and exposes processes or resources belonging to the host.",
		References:  []string{reference},
		Remediation: Remediation{Text: fix, DockerRun: dockerRun},
		Evaluate: func(t *Target, r *Rule) []Finding {
			mode, shared := evaluate(t)
			if !shared {
				return nil
			}
			return []Finding{fail(r, detail, map[string]any{"namespace_mode": mode})}
		},
	}
}
