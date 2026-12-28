// Package scan performs security analysis of a container. It always runs a set
// of dependency-free configuration checks (privilege, capabilities, mounts,
// exposure) and optionally shells out to Trivy for full CVE scanning when the
// binary is present.
package scan

import (
	"path"
	"sort"
	"strconv"
	"strings"
)

// dangerousCaps are Linux capabilities that materially widen the blast radius.
var dangerousCaps = map[string]string{
	"SYS_ADMIN":          "near-root; can mount filesystems, manipulate namespaces",
	"NET_ADMIN":          "can reconfigure host networking",
	"SYS_PTRACE":         "can inspect/modify other processes' memory",
	"SYS_MODULE":         "can load kernel modules (full host compromise)",
	"DAC_READ_SEARCH":    "can bypass file read permission checks",
	"SYS_RAWIO":          "raw I/O port access",
	"SYS_BOOT":           "can reboot the host",
	"BPF":                "can load eBPF programs with kernel-level visibility",
	"SYS_TIME":           "can alter the system clock",
	"MAC_ADMIN":          "can override mandatory access control policy",
	"MAC_OVERRIDE":       "can bypass MAC policy file restrictions",
	"SYSLOG":             "can inspect kernel logs and sensitive data",
	"DAC_OVERRIDE":       "can bypass discretionary access checks",
	"SETUID":             "can manipulate process user IDs",
	"SETGID":             "can manipulate process group IDs",
	"SYS_CHROOT":         "can enter a different filesystem root",
	"CHECKPOINT_RESTORE": "can alter process checkpoints and namespaces",
	"PERFMON":            "can access performance monitoring interfaces",
	"SYS_RESOURCE":       "can override resource limits",
	"AUDIT_CONTROL":      "can alter audit configuration and logs",
	"LINUX_IMMUTABLE":    "can manipulate immutable filesystem attributes",
}

// sensitivePath describes a host path that, when bind-mounted, is commonly
// abused. Paths are matched after normalisation (see normaliseHostPath) either
// exactly or, unless exactOnly is set, as a parent directory of the mount
// source. alwaysCritical marks paths where read-only mode offers no protection
// (sockets can still be written to).
type sensitivePath struct {
	path           string
	reason         string
	exactOnly      bool
	alwaysCritical bool
}

var sensitivePaths = []sensitivePath{
	{path: "/run/docker.sock", reason: "grants control of the Docker daemon = root on host", alwaysCritical: true},
	{path: "/run/containerd/containerd.sock", reason: "grants control of containerd = root on host", alwaysCritical: true},
	{path: "/run/podman/podman.sock", reason: "grants control of Podman = root on host", alwaysCritical: true},
	{path: "/run/crio/crio.sock", reason: "grants control of CRI-O = root on host", alwaysCritical: true},
	{path: "/run/k3s/containerd/containerd.sock", reason: "grants control of the k3s containerd daemon = root on host", alwaysCritical: true},
	{path: "/run/cri-dockerd.sock", reason: "grants control of the CRI runtime = root on host", alwaysCritical: true},
	{path: "/", reason: "host root filesystem mounted into container", exactOnly: true},
	{path: "/etc/shadow", reason: "host password hashes exposed", alwaysCritical: true},
	{path: "/etc/sudoers", reason: "host sudo policy exposed"},
	{path: "/etc/sudoers.d", reason: "host sudo policy exposed"},
	{path: "/etc/ssh", reason: "host SSH configuration and host keys exposed"},
	{path: "/etc/docker", reason: "Docker daemon configuration exposed"},
	{path: "/etc/kubernetes", reason: "Kubernetes control-plane configuration and certificates exposed"},
	{path: "/etc", reason: "host configuration exposed"},
	{path: "/proc", reason: "host process table exposed"},
	{path: "/sys", reason: "host kernel interfaces exposed"},
	{path: "/dev", reason: "host devices exposed"},
	{path: "/boot", reason: "host kernel and bootloader exposed"},
	{path: "/root", reason: "host root home directory exposed"},
	{path: "/run", reason: "host runtime sockets exposed"},
	{path: "/var/lib/docker", reason: "Docker daemon state exposed"},
	{path: "/var/lib/kubelet", reason: "kubelet state and pod secrets exposed"},
	{path: "/var/lib/etcd", reason: "etcd control-plane state exposed"},
	{path: "/var/lib/containerd", reason: "containerd state exposed"},
	{path: "/var/log", reason: "host logs and potentially sensitive operational data exposed"},
	{path: "/home", reason: "host user home directories exposed"},
	{path: "/usr", reason: "host system software exposed"},
	{path: "/lib64", reason: "host system libraries exposed"},
	{path: "/lib", reason: "host system libraries exposed"},
	{path: "/bin", reason: "host system executables exposed"},
	{path: "/sbin", reason: "host system executables exposed"},
}

// benignPaths are host paths that are routinely bind-mounted for legitimate
// reasons (timezone, CA bundles, DNS, pseudo-devices) and carry negligible
// risk. They are matched exactly after normalisation and never reported.
var benignPaths = map[string]bool{
	"/etc/localtime":                     true,
	"/etc/timezone":                      true,
	"/etc/hosts":                         true,
	"/etc/hostname":                      true,
	"/etc/resolv.conf":                   true,
	"/etc/ssl/certs":                     true,
	"/etc/ssl/certs/ca-certificates.crt": true,
	"/etc/ssl/cert.pem":                  true,
	"/etc/pki/tls/certs":                 true,
	"/etc/pki/ca-trust":                  true,
	"/etc/ca-certificates":               true,
	"/dev/null":                          true,
	"/dev/zero":                          true,
	"/dev/random":                        true,
	"/dev/urandom":                       true,
	"/dev/shm":                           true,
	"/dev/tty":                           true,
	"/dev/fuse":                          true,
}

func init() {
	// Longest path first so the most specific entry wins.
	sort.SliceStable(sensitivePaths, func(i, j int) bool {
		return len(sensitivePaths[i].path) > len(sensitivePaths[j].path)
	})
}

// normaliseHostPath cleans a bind source and folds the legacy /var/run symlink
// onto /run so both spellings are treated identically.
func normaliseHostPath(p string) string {
	p = path.Clean(strings.TrimSpace(p))
	if p == "/var/run" {
		return "/run"
	}
	if strings.HasPrefix(p, "/var/run/") {
		return "/run" + strings.TrimPrefix(p, "/var/run")
	}
	return p
}

// matchSensitive returns the most specific sensitive path covering src.
func matchSensitive(src string) (sensitivePath, bool) {
	norm := normaliseHostPath(src)
	if !strings.HasPrefix(norm, "/") || benignPaths[norm] {
		return sensitivePath{}, false
	}
	engine := EngineSocket(norm)
	for _, sp := range sensitivePaths {
		if norm == sp.path {
			return sp, true
		}
		if !sp.exactOnly && !engine && strings.HasPrefix(norm, sp.path+"/") {
			return sp, true
		}
	}
	if engine {
		// Rootless and desktop engines keep the socket in a user directory.
		return sensitivePath{path: norm, reason: "grants control of a container engine", alwaysCritical: true}, true
	}
	return sensitivePath{}, false
}

// EngineSocket reports whether a path names a container engine control socket.
func EngineSocket(source string) bool {
	switch path.Base(source) {
	case "docker.sock", "podman.sock", "containerd.sock", "crio.sock", "cri-dockerd.sock":
		return true
	default:
		return false
	}
}

// isRootUser reports whether a Config.User value ("", "root", "0", "0:0",
// "root:root", "0:1000", ...) resolves to uid 0.
func isRootUser(user string) bool {
	user = strings.TrimSpace(user)
	if user == "" {
		return true
	}
	uid := user
	if i := strings.Index(user, ":"); i >= 0 {
		uid = user[:i]
	}
	uid = strings.TrimSpace(uid)
	if uid == "" || strings.EqualFold(uid, "root") {
		return true
	}
	if n, err := strconv.ParseInt(uid, 10, 64); err == nil {
		return n == 0
	}
	return false
}

// splitSecurityOpt splits "key=value" or "key:value" into its parts.
func splitSecurityOpt(o string) (key, val string) {
	o = strings.TrimSpace(o)
	if i := strings.IndexAny(o, "=:"); i >= 0 {
		return strings.ToLower(o[:i]), o[i+1:]
	}
	return strings.ToLower(o), ""
}

func orAll(ip string) string {
	if ip == "" {
		return "0.0.0.0"
	}
	return ip
}

func orSame(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

// Summarise counts findings by severity for a one-line headline.
func Summarise(findings []Finding) map[string]int {
	counts := map[string]int{}
	for _, f := range findings {
		if f.Status == StatusSuppressed {
			continue
		}
		key := string(f.Severity)
		if f.Status == StatusPass {
			key = "PASS"
		}
		counts[key]++
	}
	return counts
}
