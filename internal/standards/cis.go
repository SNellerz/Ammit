package standards

// cisDocker relates rules to CIS Docker Benchmark 1.7 recommendations. Numbers
// changed between benchmark versions, so check them against that version.
var cisDocker = []struct {
	control, title string
	rules          []string
}{
	{"4.1", "Ensure that a user for the container has been created", []string{"AMMIT-USER-001"}},
	{"2.1", "Run the Docker daemon as a non-root user, if possible", []string{"AMMIT-HOST-001"}},
	{"2.5", "Ensure insecure registries are not used", []string{"AMMIT-HOST-007"}},
	{"2.7", "Ensure TLS authentication for Docker daemon is configured", []string{"AMMIT-HOST-009"}},
	{"2.9", "Enable user namespace support", []string{"AMMIT-HOST-002"}},
	{"2.15", "Ensure live restore is enabled", []string{"AMMIT-HOST-003"}},
	{"2.18", "Ensure that experimental features are not implemented in production", []string{"AMMIT-HOST-006"}},
	{"4.4", "Ensure images are scanned and rebuilt to include security patches", []string{"AMMIT-IMG-003"}},
	{"5.1", "Ensure swarm mode is not enabled, if not needed", []string{"AMMIT-HOST-008"}},
	{"5.2", "Ensure that, if applicable, an AppArmor profile is enabled", []string{"AMMIT-SECOPT-003", "AMMIT-SECOPT-007"}},
	{"5.3", "Ensure that, if applicable, SELinux security options are set", []string{"AMMIT-SECOPT-004"}},
	{"5.4", "Ensure that Linux kernel capabilities are restricted within containers", []string{"AMMIT-CAP-001", "AMMIT-CAP-002", "AMMIT-CAP-003", "AMMIT-CAP-004"}},
	{"5.5", "Ensure that privileged containers are not used", []string{"AMMIT-PRIV-001"}},
	{"5.6", "Ensure sensitive host system directories are not mounted on containers", []string{"AMMIT-MOUNT-001"}},
	{"5.9", "Ensure that only needed ports are open on the container", []string{"AMMIT-NET-003"}},
	{"5.10", "Ensure that the host's network namespace is not shared", []string{"AMMIT-NET-001"}},
	{"5.11", "Ensure that the memory usage for containers is limited", []string{"AMMIT-RES-003"}},
	{"5.12", "Ensure that CPU priority is set appropriately on containers", []string{"AMMIT-RES-004"}},
	{"5.13", "Ensure that the container's root filesystem is mounted as read only", []string{"AMMIT-FS-001"}},
	{"5.14", "Ensure that incoming container traffic is bound to a specific host interface", []string{"AMMIT-NET-002"}},
	{"5.16", "Ensure that the host's process namespace is not shared", []string{"AMMIT-NS-001"}},
	{"5.17", "Ensure that the host's IPC namespace is not shared", []string{"AMMIT-NS-002"}},
	{"5.18", "Ensure that host devices are not directly exposed to containers", []string{"AMMIT-DEV-001", "AMMIT-DEV-002", "AMMIT-DEV-003", "AMMIT-DEV-004", "AMMIT-DEV-005"}},
	{"5.20", "Ensure mount propagation mode is not set to shared", []string{"AMMIT-MOUNT-010"}},
	{"5.21", "Ensure that the host's UTS namespace is not shared", []string{"AMMIT-NS-003"}},
	{"5.22", "Ensure the default seccomp profile is not disabled", []string{"AMMIT-SECOPT-002", "AMMIT-HOST-004"}},
	{"5.26", "Ensure that the container is restricted from acquiring additional privileges", []string{"AMMIT-SECOPT-001"}},
	{"5.29", "Ensure that the PIDs cgroup limit is used", []string{"AMMIT-RES-001"}},
	{"5.30", "Ensure that Docker's default bridge docker0 is not used", []string{"AMMIT-NET-005"}},
	{"5.31", "Ensure that the host's user namespaces are not shared", []string{"AMMIT-NS-005"}},
	{"5.32", "Ensure that the Docker socket is not mounted inside any containers", []string{"AMMIT-MOUNT-001"}},
}

var cisByRule = func() map[string][]Mapping {
	out := map[string][]Mapping{}
	for _, item := range cisDocker {
		for _, rule := range item.rules {
			out[rule] = append(out[rule], Mapping{
				Standard: "CIS Docker Benchmark", Version: "1.7", Control: item.control,
				Confidence: ConfidenceMedium, Note: item.title + ".",
			})
		}
	}
	return out
}()
