package scan

import (
	"fmt"
	"path"
	"sort"
	"strings"
)

func init() {
	registerRule(Rule{
		ID: "AMMIT-DEV-001", Name: "host_device_exposed", Title: "Host device exposed",
		Area: "DEV", Severity: SeverityLow,
		Description: "Checks whether host devices are passed into the container.",
		Rationale:   "Direct device access broadens the kernel and hardware attack surface and can bypass filesystem isolation.",
		References:  []string{"https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities"},
		Remediation: Remediation{Text: "Remove device passthrough unless the workload strictly requires it.", DockerRun: "remove --device <device>"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			devices := append([]struct {
				PathOnHost        string `json:"PathOnHost"`
				PathInContainer   string `json:"PathInContainer"`
				CgroupPermissions string `json:"CgroupPermissions"`
			}(nil), t.Inspection.HostConfig.Devices...)
			sort.Slice(devices, func(i, j int) bool { return devices[i].PathOnHost < devices[j].PathOnHost })
			var out []Finding
			for _, dev := range devices {
				if deviceTier(dev.PathOnHost) != "other" {
					continue
				}
				pathIn := orSame(dev.PathInContainer, dev.PathOnHost)
				perms := orDefault(dev.CgroupPermissions, "rwm")
				out = append(out, fail(r,
					fmt.Sprintf("%s is passed through as %s (%s); device access widens the kernel attack surface.", dev.PathOnHost, pathIn, perms),
					map[string]any{"path_on_host": dev.PathOnHost, "path_in_container": pathIn, "permissions": perms}))
			}
			return out
		},
	})

	for _, spec := range []struct {
		id, name, title, tier, detail string
		severity                      Severity
	}{
		{"AMMIT-DEV-002", "kernel_memory_device", "Kernel memory device exposed", "critical", "Memory-mapped system device access can directly compromise the kernel.", SeverityCritical},
		{"AMMIT-DEV-003", "block_device_exposed", "Host block device exposed", "block", "Raw block devices can disclose or overwrite host data.", SeverityHigh},
		{"AMMIT-DEV-004", "virtual_device_exposed", "Virtual device exposed", "virtual", "Virtual devices broaden access to host acceleration and filesystem interfaces.", SeverityMedium},
	} {
		spec := spec
		registerRule(Rule{
			ID: spec.id, Name: spec.name, Title: spec.title,
			Area: "DEV", Severity: spec.severity,
			Description: "Checks host device passthrough for this risk tier.",
			Rationale:   spec.detail,
			References:  []string{"https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities"},
			Remediation: Remediation{Text: "Remove the host device mapping unless the workload has a strict, reviewed requirement.", DockerRun: "remove --device <device>"},
			Evaluate: func(t *Target, r *Rule) []Finding {
				if t == nil || t.Inspection == nil {
					return nil
				}
				var out []Finding
				for _, dev := range t.Inspection.HostConfig.Devices {
					if deviceTier(dev.PathOnHost) != spec.tier {
						continue
					}
					out = append(out, fail(r, dev.PathOnHost+" is passed through: "+spec.detail,
						map[string]any{"path_on_host": dev.PathOnHost, "path_in_container": orSame(dev.PathInContainer, dev.PathOnHost), "permissions": orDefault(dev.CgroupPermissions, "rwm")}))
				}
				sort.Slice(out, func(i, j int) bool {
					return fmt.Sprint(out[i].Evidence["path_on_host"]) < fmt.Sprint(out[j].Evidence["path_on_host"])
				})
				return out
			},
		})
	}

	registerRule(Rule{
		ID: "AMMIT-MOUNT-001", Name: "sensitive_host_mount", Title: "Sensitive host path mounted",
		Area: "MOUNT", Severity: SeverityHigh,
		Description: "Checks bind mounts for sensitive host files, directories, sockets, and runtimes.",
		Rationale:   "Sensitive bind mounts expose host configuration or security-critical control sockets to an isolated workload.",
		References:  []string{"https://docs.docker.com/engine/storage/bind-mounts/"},
		Remediation: Remediation{Text: "Remove the sensitive bind mount or replace it with a narrowly scoped, non-sensitive volume.", DockerRun: "remove --mount or -v for the sensitive source"},
		Evaluate: func(t *Target, r *Rule) []Finding {
			if t == nil || t.Inspection == nil {
				return nil
			}
			mounts := append([]struct {
				Type        string `json:"Type"`
				Source      string `json:"Source"`
				Destination string `json:"Destination"`
				Mode        string `json:"Mode"`
				RW          bool   `json:"RW"`
				Propagation string `json:"Propagation"`
			}(nil), t.Inspection.Mounts...)
			sort.Slice(mounts, func(i, j int) bool {
				if mounts[i].Source == mounts[j].Source {
					return mounts[i].Destination < mounts[j].Destination
				}
				return mounts[i].Source < mounts[j].Source
			})
			seen := map[string]bool{}
			var out []Finding
			for _, mount := range mounts {
				if mount.Type != "" && mount.Type != "bind" {
					continue
				}
				key := mount.Source + "->" + mount.Destination
				if seen[key] {
					continue
				}
				seen[key] = true
				sp, sensitive := matchSensitive(mount.Source)
				if !sensitive {
					continue
				}
				finding := fail(r, fmt.Sprintf("%s (%s, mounted at %s).", sp.reason, mountMode(mount.RW), mount.Destination),
					map[string]any{"source": mount.Source, "destination": mount.Destination, "rw": mount.RW})
				if mount.RW || sp.alwaysCritical {
					finding.Severity = SeverityCritical
				}
				out = append(out, finding)
			}
			return out
		},
	})
}

func mountMode(rw bool) string {
	if rw {
		return "read-write"
	}
	return "read-only"
}

// blockDevices are path prefixes for physical, virtual, and mapped disks.
var blockDevices = []string{
	"/dev/sd", "/dev/hd", "/dev/vd", "/dev/xvd", "/dev/nvme", "/dev/mmcblk", "/dev/dm-",
	"/dev/md", "/dev/loop", "/dev/nbd", "/dev/rbd", "/dev/mapper/", "/dev/disk/", "/dev/block/",
}

func deviceTier(device string) string {
	device = path.Clean(device)
	switch device {
	case "/dev/mem", "/dev/kmem", "/dev/port":
		return "critical"
	case "/dev/kvm", "/dev/fuse", "/dev/net/tun", "/dev/vhost-net", "/dev/vhost-vsock":
		return "virtual"
	case "/dev", "/dev/mapper", "/dev/disk", "/dev/block":
		return "block" // A directory passes through every device below it.
	}
	for _, prefix := range blockDevices {
		if strings.HasPrefix(device, prefix) {
			return "block"
		}
	}
	return "other"
}
