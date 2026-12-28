package source

import (
	"slices"
	"strconv"
	"strings"

	"github.com/SNellerz/Ammit/internal/docker"
	"github.com/SNellerz/Ammit/internal/secrets"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

const (
	redacted         = "[REDACTED]"
	defaultCPUPeriod = 100_000
)

// DockerWorkload returns the normalized workload for a container inspection.
func DockerWorkload(inspection *docker.Inspection) *snapshot.Workload {
	if inspection == nil {
		return nil
	}
	return dockerWorkload(inspection)
}

// environmentValue normalizes one variable. Secret-looking keys are redacted
// in full; credentials embedded in any other value are masked and recorded.
func environmentValue(key, value string) snapshot.EnvironmentValue {
	if secrets.SensitiveKey(key) {
		return snapshot.EnvironmentValue{Key: key, Value: redacted, Masked: true, Sensitive: true}
	}
	masked := secrets.MaskText(value)
	return snapshot.EnvironmentValue{
		Key: key, Value: masked, Masked: masked != value, Credential: secrets.HasCredential(value),
	}
}

// cpuLimit returns the CPU limit in billionths of a CPU, or 0 when unlimited.
func cpuLimit(nanoCPUs, quota, period int64) int64 {
	if nanoCPUs > 0 || quota <= 0 {
		return max(nanoCPUs, 0)
	}
	if period <= 0 {
		period = defaultCPUPeriod
	}
	return int64(float64(quota) / float64(period) * 1e9)
}

// primaryGroup returns the group in a "user:group" value. A bare root user
// belongs to the root group; any other bare user resolves inside the image.
func primaryGroup(user string) string {
	name, group, found := strings.Cut(strings.TrimSpace(user), ":")
	if found && group != "" {
		return group
	}
	if name == "" || name == "0" || strings.EqualFold(name, "root") {
		return "0"
	}
	return ""
}

func groupObservation(user, primary string, supplemental []string, source string) snapshot.Observation {
	value := map[string]any{"primary": primary, "supplemental": supplemental}
	switch {
	case strings.Contains(user, ":") && primary != "":
		return observed("workload.group", value, source)
	case primary != "" || slices.ContainsFunc(supplemental, snapshot.PrivilegedGroup):
		return snapshot.Observation{
			Field: "workload.group", State: snapshot.ObservationInferred, Value: value,
			Source: source, Confidence: snapshot.ConfidenceMedium,
			Detail: "the primary group is not stated and follows from the user",
		}
	default:
		return snapshot.Observation{
			Field: "workload.group", State: snapshot.ObservationUnsupported,
			Source: source, Confidence: snapshot.ConfidenceMedium,
			Detail: "the primary group is resolved from the image user database",
		}
	}
}

func groupIDs(values []int64) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, strconv.FormatInt(value, 10))
	}
	return out
}
