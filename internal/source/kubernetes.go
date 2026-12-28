package source

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SNellerz/Ammit/internal/secrets"
	"github.com/SNellerz/Ammit/internal/snapshot"
)

type KubernetesCollector struct {
	AmmitVersion string
	Ruleset      string
	Command      string
	Namespace    string
	Context      string
	Selector     string
	Kubeconfig   string
	Timeout      time.Duration
}

type kubePodList struct {
	Items []kubePod `json:"items"`
}

type kubePod struct {
	Metadata struct {
		Name      string            `json:"name"`
		Namespace string            `json:"namespace"`
		UID       string            `json:"uid"`
		Labels    map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		NodeName              string                  `json:"nodeName"`
		ServiceAccountName    string                  `json:"serviceAccountName"`
		AutomountSAToken      *bool                   `json:"automountServiceAccountToken"`
		HostNetwork           bool                    `json:"hostNetwork"`
		HostPID               bool                    `json:"hostPID"`
		HostIPC               bool                    `json:"hostIPC"`
		ShareProcessNamespace *bool                   `json:"shareProcessNamespace"`
		RestartPolicy         string                  `json:"restartPolicy"`
		Containers            []kubeContainer         `json:"containers"`
		InitContainers        []kubeContainer         `json:"initContainers"`
		EphemeralContainers   []kubeContainer         `json:"ephemeralContainers"`
		Volumes               []kubeVolume            `json:"volumes"`
		SecurityContext       *kubePodSecurityContext `json:"securityContext"`
		HostAliases           []any                   `json:"hostAliases"`
		RuntimeClassName      *string                 `json:"runtimeClassName"`
		HostUsers             *bool                   `json:"hostUsers"`
		Tolerations           []kubeToleration        `json:"tolerations"`
		OS                    *struct {
			Name string `json:"name"`
		} `json:"os"`
	} `json:"spec"`
	Status struct {
		Phase                      string               `json:"phase"`
		PodIP                      string               `json:"podIP"`
		ContainerStatuses          []kubeContainerState `json:"containerStatuses"`
		InitContainerStatuses      []kubeContainerState `json:"initContainerStatuses"`
		EphemeralContainerStatuses []kubeContainerState `json:"ephemeralContainerStatuses"`
	} `json:"status"`
}

type kubeToleration struct {
	Key      string `json:"key"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
	Effect   string `json:"effect"`
}

type kubeContainer struct {
	Name            string               `json:"name"`
	Image           string               `json:"image"`
	Command         []string             `json:"command"`
	Args            []string             `json:"args"`
	WorkingDir      string               `json:"workingDir"`
	Env             []kubeEnv            `json:"env"`
	EnvFrom         []kubeEnvFrom        `json:"envFrom"`
	Ports           []kubePort           `json:"ports"`
	VolumeMounts    []kubeVolumeMount    `json:"volumeMounts"`
	Resources       kubeResources        `json:"resources"`
	SecurityContext *kubeSecurityContext `json:"securityContext"`
}

type kubeSecurityContext struct {
	Privileged               *bool        `json:"privileged"`
	ReadOnlyRootFilesystem   *bool        `json:"readOnlyRootFilesystem"`
	RunAsNonRoot             *bool        `json:"runAsNonRoot"`
	RunAsUser                *int64       `json:"runAsUser"`
	AllowPrivilegeEscalation *bool        `json:"allowPrivilegeEscalation"`
	Capabilities             *kubeCaps    `json:"capabilities"`
	SeccompProfile           *kubeProfile `json:"seccompProfile"`
	AppArmorProfile          *kubeProfile `json:"appArmorProfile"`
	SELinuxOptions           *kubeSELinux `json:"seLinuxOptions"`
	RunAsGroup               *int64       `json:"runAsGroup"`
	ProcMount                string       `json:"procMount"`
	WindowsOptions           *kubeWindows `json:"windowsOptions"`
}

type kubeSELinux struct {
	Type string `json:"type"`
}

type kubeWindows struct {
	HostProcess *bool `json:"hostProcess"`
}

type kubeSysctl struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type kubeEnvFrom struct {
	SecretRef *struct {
		Name string `json:"name"`
	} `json:"secretRef"`
}

type kubePodSecurityContext struct {
	RunAsNonRoot    *bool        `json:"runAsNonRoot"`
	RunAsUser       *int64       `json:"runAsUser"`
	SeccompProfile  *kubeProfile `json:"seccompProfile"`
	AppArmorProfile *kubeProfile `json:"appArmorProfile"`
	SELinuxOptions  *kubeSELinux `json:"seLinuxOptions"`
	RunAsGroup      *int64       `json:"runAsGroup"`
	Groups          []int64      `json:"supplementalGroups"`
	Sysctls         []kubeSysctl `json:"sysctls"`
	WindowsOptions  *kubeWindows `json:"windowsOptions"`
}

type kubeCaps struct {
	Add  []string `json:"add"`
	Drop []string `json:"drop"`
}

type kubeProfile struct {
	Type             string `json:"type"`
	LocalhostProfile string `json:"localhostProfile"`
}

type kubeEnv struct {
	Name      string         `json:"name"`
	Value     string         `json:"value"`
	ValueFrom map[string]any `json:"valueFrom"`
}

type kubePort struct {
	ContainerPort int32  `json:"containerPort"`
	Protocol      string `json:"protocol"`
	HostIP        string `json:"hostIP"`
	HostPort      int32  `json:"hostPort"`
}

type kubeVolumeMount struct {
	Name             string `json:"name"`
	MountPath        string `json:"mountPath"`
	ReadOnly         bool   `json:"readOnly"`
	MountPropagation string `json:"mountPropagation"`
}

type kubeVolume struct {
	Name     string `json:"name"`
	HostPath *struct {
		Path string  `json:"path"`
		Type *string `json:"type"`
	} `json:"hostPath"`
	EmptyDir              map[string]any `json:"emptyDir"`
	Secret                map[string]any `json:"secret"`
	ConfigMap             map[string]any `json:"configMap"`
	PersistentVolumeClaim map[string]any `json:"persistentVolumeClaim"`
	Projected             *struct {
		Sources []struct {
			ServiceAccountToken *struct {
				Audience string `json:"audience"`
			} `json:"serviceAccountToken"`
		} `json:"sources"`
	} `json:"projected"`
}

type kubeResources struct {
	Limits   map[string]string `json:"limits"`
	Requests map[string]string `json:"requests"`
}

type kubeContainerState struct {
	Name         string `json:"name"`
	Image        string `json:"image"`
	ImageID      string `json:"imageID"`
	ContainerID  string `json:"containerID"`
	Ready        bool   `json:"ready"`
	RestartCount int32  `json:"restartCount"`
}

func (c *KubernetesCollector) Kind() snapshot.SourceKind { return snapshot.SourceKubernetes }

func (c *KubernetesCollector) Resolve(ctx context.Context, target string, opts ResolveOptions) ([]snapshot.TargetRef, error) {
	resolved := c.withOptions(opts)
	// Audit reports identify a container as kubernetes://namespace/pod/container,
	// so that form must resolve back to the same single container.
	containerName := ""
	if parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(target), "kubernetes://"), "/"); len(parts) == 3 &&
		kubeNamespacePattern.MatchString(parts[0]) && parts[1] != "" && parts[2] != "" {
		if resolved.Namespace != "" && resolved.Namespace != parts[0] {
			return nil, fmt.Errorf("Kubernetes target %q conflicts with namespace %q", target, resolved.Namespace)
		}
		resolved.Namespace, containerName = parts[0], parts[2]
		target = parts[1]
	}
	pods, err := resolved.pods(ctx, target)
	if err != nil {
		return nil, err
	}
	targets := make([]snapshot.TargetRef, 0)
	for _, pod := range pods {
		containers := append(append([]kubeContainer(nil), pod.Spec.Containers...), pod.Spec.InitContainers...)
		containers = append(containers, pod.Spec.EphemeralContainers...)
		for _, container := range containers {
			if containerName != "" && container.Name != containerName {
				continue
			}
			targets = append(targets, snapshot.TargetRef{
				Kind:      snapshot.SourceKubernetes,
				URI:       "kubernetes://" + pod.Metadata.Namespace + "/" + pod.Metadata.Name + "/" + container.Name,
				Name:      pod.Metadata.Namespace + "/" + pod.Metadata.Name + "/" + container.Name,
				Namespace: pod.Metadata.Namespace, Context: resolved.Context, Selector: resolved.Selector,
			})
		}
	}
	sort.SliceStable(targets, func(i, j int) bool { return targets[i].URI < targets[j].URI })
	if len(targets) == 0 {
		return nil, fmt.Errorf("Kubernetes target %q contains no containers", target)
	}
	return targets, nil
}

func (c *KubernetesCollector) Collect(ctx context.Context, target snapshot.TargetRef) (snapshot.Snapshot, error) {
	parts := strings.Split(strings.TrimPrefix(target.URI, "kubernetes://"), "/")
	if len(parts) != 3 {
		return snapshot.Snapshot{}, fmt.Errorf("invalid Kubernetes target %q", target.URI)
	}
	namespace, podName, containerName := parts[0], parts[1], parts[2]
	resolved := *c
	resolved.Namespace = namespace
	pods, err := resolved.pods(ctx, podName)
	if err != nil {
		return snapshot.Snapshot{}, err
	}
	if len(pods) != 1 {
		return snapshot.Snapshot{}, fmt.Errorf("Kubernetes pod %s/%s was not uniquely resolved", namespace, podName)
	}
	pod := pods[0]
	container, ok := findKubeContainer(pod, containerName)
	if !ok {
		return snapshot.Snapshot{}, fmt.Errorf("Kubernetes container %q was not found in %s/%s", containerName, namespace, podName)
	}
	return c.snapshot(target, pod, container, containerState(pod, containerName), time.Now().UTC()), nil
}

func (c *KubernetesCollector) withOptions(opts ResolveOptions) *KubernetesCollector {
	copy := *c
	if opts.Namespace != "" {
		copy.Namespace = opts.Namespace
	}
	if opts.Context != "" {
		copy.Context = opts.Context
	}
	if opts.Selector != "" {
		copy.Selector = opts.Selector
	}
	if opts.Kubeconfig != "" {
		copy.Kubeconfig = opts.Kubeconfig
	}
	return &copy
}

// Pod names are DNS subdomains and namespaces are DNS labels. Anything else,
// including values that kubectl would read as flags, is rejected.
var (
	kubePodNamePattern   = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	kubeNamespacePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

func (c *KubernetesCollector) pods(ctx context.Context, target string) ([]kubePod, error) {
	target = strings.TrimSpace(strings.TrimPrefix(target, "kubernetes://"))
	if slash := strings.IndexByte(target, '/'); slash >= 0 && c.Namespace == "" {
		c.Namespace = target[:slash]
		target = target[slash+1:]
	}
	if c.Namespace != "" && !kubeNamespacePattern.MatchString(c.Namespace) {
		return nil, fmt.Errorf("invalid Kubernetes namespace %q", c.Namespace)
	}
	all := target == "" || target == "*"
	if !all && !kubePodNamePattern.MatchString(target) {
		return nil, fmt.Errorf("invalid Kubernetes pod name %q", target)
	}
	args := c.baseArgs()
	args = append(args, "get")
	if all {
		args = append(args, "pods")
	} else {
		args = append(args, "pod")
	}
	if c.Selector != "" {
		args = append(args, "-l", c.Selector)
	}
	args = append(args, "-o", "json")
	if !all {
		args = append(args, "--", target)
	}
	output, err := c.run(ctx, args...)
	if err != nil {
		return nil, err
	}
	if all {
		var list kubePodList
		if err := json.Unmarshal(output, &list); err != nil {
			return nil, fmt.Errorf("decode Kubernetes pod list: %w", err)
		}
		return list.Items, nil
	}
	var pod kubePod
	if err := json.Unmarshal(output, &pod); err != nil {
		return nil, fmt.Errorf("decode Kubernetes pod: %w", err)
	}
	return []kubePod{pod}, nil
}

func (c *KubernetesCollector) baseArgs() []string {
	args := make([]string, 0, 8)
	if c.Kubeconfig != "" {
		args = append(args, "--kubeconfig", c.Kubeconfig)
	}
	if c.Context != "" {
		args = append(args, "--context", c.Context)
	}
	if c.Namespace != "" {
		args = append(args, "--namespace", c.Namespace)
	}
	return args
}

func (c *KubernetesCollector) run(ctx context.Context, args ...string) ([]byte, error) {
	command := strings.TrimSpace(c.Command)
	if command == "" {
		command = "kubectl"
	}
	path, err := exec.LookPath(command)
	if err != nil {
		return nil, fmt.Errorf("kubectl is unavailable: %w", err)
	}
	output, detail, err := runCommand(ctx, c.Timeout, path, args...)
	if err != nil {
		if detail != "" {
			return nil, fmt.Errorf("kubectl: %s", detail)
		}
		return nil, fmt.Errorf("kubectl: %w", err)
	}
	return output, nil
}

func (c *KubernetesCollector) snapshot(target snapshot.TargetRef, pod kubePod, container kubeContainer, state kubeContainerState, collectedAt time.Time) snapshot.Snapshot {
	env := normalizeKubeEnvironment(container.Env)
	mounts := normalizeKubeMounts(pod, container.VolumeMounts)
	ports := normalizeKubePorts(container.Ports)
	security := container.SecurityContext
	podSecurity := pod.Spec.SecurityContext
	user := ""
	privileged := false
	readOnly := false
	capAdd, capDrop := []string(nil), []string(nil)
	securityOptions := []string(nil)
	apparmor := ""
	seccomp := (*kubeProfile)(nil)
	var runAsUser *int64
	var runAsNonRoot *bool
	if podSecurity != nil {
		runAsUser = podSecurity.RunAsUser
		runAsNonRoot = podSecurity.RunAsNonRoot
		seccomp = podSecurity.SeccompProfile
		if podSecurity.AppArmorProfile != nil {
			apparmor = podSecurity.AppArmorProfile.Type
		}
	}
	if security != nil {
		privileged = boolValue(security.Privileged)
		readOnly = boolValue(security.ReadOnlyRootFilesystem)
		if security.RunAsUser != nil {
			runAsUser = security.RunAsUser
		}
		if security.RunAsNonRoot != nil {
			runAsNonRoot = security.RunAsNonRoot
		}
		if security.Capabilities != nil {
			capAdd = append([]string(nil), security.Capabilities.Add...)
			capDrop = append([]string(nil), security.Capabilities.Drop...)
		}
		if security.SeccompProfile != nil {
			seccomp = security.SeccompProfile
		}
		if security.AppArmorProfile != nil {
			apparmor = security.AppArmorProfile.Type
		}
	}
	if runAsUser != nil {
		user = strconv.FormatInt(*runAsUser, 10)
	} else if boolValue(runAsNonRoot) {
		user = "non-root"
	}
	if seccomp != nil {
		securityOptions = append(securityOptions, "seccomp="+normalizeKubeProfileType(seccomp.Type))
	}
	if apparmor != "" {
		securityOptions = append(securityOptions, "apparmor="+normalizeKubeProfileType(apparmor))
	}
	if security != nil && security.AllowPrivilegeEscalation != nil && !*security.AllowPrivilegeEscalation {
		securityOptions = append(securityOptions, "no-new-privileges:true")
	}
	if strings.EqualFold(kubeSELinuxType(podSecurity, security), "spc_t") {
		securityOptions = append(securityOptions, "label=type:spc_t")
	}
	if security != nil && strings.EqualFold(security.ProcMount, "Unmasked") {
		securityOptions = append(securityOptions, "systempaths=unconfined")
	}
	group, supplemental, groupState := kubeGroups(podSecurity, security, user)
	sysctls := map[string]string{}
	if podSecurity != nil {
		for _, sysctl := range podSecurity.Sysctls {
			sysctls[sysctl.Name] = sysctl.Value
		}
	}
	token, tokenState := kubeServiceAccountToken(pod, container)
	secretEnvironment := kubeSecretEnvironment(container)
	command := append(append([]string(nil), container.Command...), container.Args...)
	kubernetes := &snapshot.KubernetesWorkload{
		ServiceAccountToken: token, HostUsers: pod.Spec.HostUsers == nil || *pod.Spec.HostUsers,
		HostProcess:           kubeHostProcess(podSecurity, security),
		ShareProcessNamespace: boolValue(pod.Spec.ShareProcessNamespace),
		WindowsPod:            pod.Spec.OS != nil && strings.EqualFold(pod.Spec.OS.Name, "windows"),
		SecretEnvironment:     secretEnvironment,
		Namespace:             pod.Metadata.Namespace, PrivilegedSiblings: kubePrivilegedSiblings(pod, container.Name),
		ControlPlaneToleration: kubeToleratesControlPlane(pod.Spec.Tolerations),
	}
	if seccomp != nil {
		kubernetes.SeccompProfile = seccomp.Type
	}
	namespaces := map[string]string{
		"network": namespaceMode(pod.Spec.HostNetwork),
		"pid":     namespaceMode(pod.Spec.HostPID),
		"ipc":     namespaceMode(pod.Spec.HostIPC),
	}
	if pod.Spec.ShareProcessNamespace != nil && *pod.Spec.ShareProcessNamespace {
		namespaces["pod"] = "shared"
	}
	workload := &snapshot.Workload{
		Identity: pod.Metadata.UID + "/" + container.Name,
		ImageRef: container.Image, ImageID: kubeImageID(state.ImageID),
		Runtime: runtimeClass(pod), State: pod.Status.Phase, User: user,
		Privileged: privileged, ReadonlyRootFS: readOnly, CapabilitiesAdd: capAdd,
		CapabilitiesDrop: capDrop, SecurityOptions: securityOptions, Namespaces: namespaces,
		Mounts: mounts, Ports: ports, Environment: env,
		Resources: snapshot.ResourceLimits{
			MemoryBytes: parseKubeQuantity(container.Resources.Limits["memory"]),
			NanoCPUs:    parseKubeCPU(container.Resources.Limits["cpu"]),
		},
		AppArmorProfile: apparmor, Sysctls: sysctls,
		Command: secrets.MaskArgs(command), CommandCredential: secrets.HasCredentialArgs(command),
		PrimaryGroup: group, SupplementalGroups: supplemental, Kubernetes: kubernetes,
	}
	observations := []snapshot.Observation{
		kubeObserved("workload.identity", workload.Identity),
		kubeObserved("workload.image_ref", container.Image),
		kubeObserved("workload.user", user),
		kubeObserved("workload.privileged", privileged),
		kubeObserved("workload.readonly_rootfs", readOnly),
		kubeObserved("workload.capabilities", map[string][]string{"add": capAdd, "drop": capDrop}),
		kubeObserved("workload.security_options", securityOptions),
		kubeObserved("workload.namespaces", namespaces),
		kubeObserved("workload.mounts", len(mounts)),
		kubeObserved("workload.devices", 0),
		kubeObserved("workload.environment", len(env)),
		kubeObserved("workload.ports", len(ports)),
		kubeObserved("workload.resources", workload.Resources),
		kubeUnsupported("workload.resources.pids"),
		kubeObserved("workload.resources.memory", workload.Resources.MemoryBytes),
		kubeUnsupported("workload.resources.oom_kill"),
		kubeObserved("workload.apparmor_profile", apparmor),
		kubeObserved("workload.sysctls", len(sysctls)),
		kubeUnsupported("workload.device_cgroup_rules"),
		kubeObserved("workload.resources.cpu", workload.Resources.NanoCPUs),
		kubeCommandObservation(container),
		groupState,
		tokenState,
		kubeObserved("workload.host_users", kubernetes.HostUsers),
		kubeObserved("workload.host_process", kubernetes.HostProcess),
		kubeObserved("workload.share_process_namespace", kubernetes.ShareProcessNamespace),
		kubeObserved("workload.seccomp_profile", kubernetes.SeccompProfile),
		kubeObserved("workload.secret_environment", len(secretEnvironment)),
		kubeObserved("workload.privileged_siblings", len(kubernetes.PrivilegedSiblings)),
		kubeObserved("workload.kubernetes_namespace", kubernetes.Namespace),
		kubeObserved("workload.tolerations", len(pod.Spec.Tolerations)),
		kubeObserved("workload.publish_all_ports", false),
		kubeObserved("workload.extra_hosts", len(pod.Spec.HostAliases)),
		kubeUnavailable("workload.masked_paths", "masked paths are not exposed by Pod JSON"),
		kubeUnavailable("workload.readonly_paths", "read-only paths are not exposed by Pod JSON"),
		kubeObserved("workload.runtime", runtimeClass(pod)),
		kubeInferred("workload.state", pod.Status.Phase),
		kubeInferred("workload.log_driver"),
		kubeImageIDObservation(state.ImageID),
		kubeObserved("image.reference", container.Image),
		kubeUnsupported("image.created"),
		kubeUnsupported("image.user"),
		kubeUnsupported("host.runtime"),
		kubeUnsupported("host.security_options"),
		kubeUnsupported("host.cgroup"),
		kubeUnsupported("host.userns_remap"),
		kubeUnsupported("host.live_restore"),
		kubeUnsupported("host.experimental"),
		kubeUnsupported("host.insecure_registries"),
		kubeUnsupported("host.swarm_state"),
		kubeUnsupported("host.api_exposure"),
	}
	image := &snapshot.Image{ID: kubeImageID(state.ImageID), Reference: container.Image}
	if state.ImageID != "" {
		image.RepoDigests = []string{kubeImageID(state.ImageID)}
	}
	return snapshot.Snapshot{
		Target: target, Workload: workload, Image: image, Observations: observations,
		Coverage: snapshot.BuildCoverage(observations),
		Provenance: snapshot.Provenance{
			Source: snapshot.SourceKubernetes, CollectedAt: collectedAt,
			Collector: "kubernetes-kubectl-json", AmmitVersion: c.AmmitVersion,
			RulesetVersion: c.Ruleset,
		},
	}
}

func findKubeContainer(pod kubePod, name string) (kubeContainer, bool) {
	all := append(append([]kubeContainer(nil), pod.Spec.Containers...), pod.Spec.InitContainers...)
	all = append(all, pod.Spec.EphemeralContainers...)
	for _, container := range all {
		if container.Name == name {
			return container, true
		}
	}
	return kubeContainer{}, false
}

func containerState(pod kubePod, name string) kubeContainerState {
	groups := [][]kubeContainerState{
		pod.Status.ContainerStatuses,
		pod.Status.InitContainerStatuses,
		pod.Status.EphemeralContainerStatuses,
	}
	for _, states := range groups {
		for _, state := range states {
			if state.Name == name {
				return state
			}
		}
	}
	return kubeContainerState{Name: name}
}

func normalizeKubeEnvironment(values []kubeEnv) []snapshot.EnvironmentValue {
	out := make([]snapshot.EnvironmentValue, 0, len(values))
	for _, value := range values {
		normalized := environmentValue(value.Name, value.Value)
		if value.ValueFrom != nil {
			normalized.Value, normalized.Masked = redacted, true
		}
		out = append(out, normalized)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

func normalizeKubeMounts(pod kubePod, mounts []kubeVolumeMount) []snapshot.Mount {
	volumes := make(map[string]kubeVolume, len(pod.Spec.Volumes))
	for _, volume := range pod.Spec.Volumes {
		volumes[volume.Name] = volume
	}
	out := make([]snapshot.Mount, 0, len(mounts))
	for _, mount := range mounts {
		volume := volumes[mount.Name]
		source := ""
		kind := "volume"
		if volume.HostPath != nil {
			source = volume.HostPath.Path
			kind = "bind"
		}
		out = append(out, snapshot.Mount{
			Type: kind, Source: source, Destination: mount.MountPath,
			ReadOnly: mount.ReadOnly, Mode: volumeMode(mount.ReadOnly),
			Propagation: kubeMountPropagation(mount.MountPropagation),
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Destination < out[j].Destination })
	return out
}

func normalizeKubePorts(values []kubePort) []snapshot.Port {
	out := make([]snapshot.Port, 0, len(values))
	for _, value := range values {
		protocol := strings.ToLower(value.Protocol)
		if protocol == "" {
			protocol = "tcp"
		}
		host := ""
		if value.HostPort > 0 {
			host = strconv.FormatInt(int64(value.HostPort), 10)
		}
		out = append(out, snapshot.Port{
			Container: strconv.FormatInt(int64(value.ContainerPort), 10) + "/" + protocol,
			HostIP:    value.HostIP, Host: host,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Container < out[j].Container })
	return out
}

const serviceAccountMountPath = "/var/run/secrets/kubernetes.io/serviceaccount"

// kubeServiceAccountToken reports whether an API token reaches the container.
// The mounted volume is the strongest evidence, because admission adds it when
// either the Pod or its ServiceAccount allows automounting.
func kubeServiceAccountToken(pod kubePod, container kubeContainer) (bool, snapshot.Observation) {
	const field = "workload.service_account_token"
	tokenVolumes := map[string]bool{}
	for _, volume := range pod.Spec.Volumes {
		if volume.Projected == nil {
			continue
		}
		for _, item := range volume.Projected.Sources {
			// A token with its own audience is for another service, not the API.
			if item.ServiceAccountToken != nil && item.ServiceAccountToken.Audience == "" {
				tokenVolumes[volume.Name] = true
			}
		}
	}
	for _, mount := range container.VolumeMounts {
		if tokenVolumes[mount.Name] || strings.TrimRight(mount.MountPath, "/") == serviceAccountMountPath {
			return true, kubeObserved(field, true)
		}
	}
	switch automount := pod.Spec.AutomountSAToken; {
	case automount == nil:
		return false, kubeUnavailable(field,
			"the Pod does not set automountServiceAccountToken and shows no token volume; the ServiceAccount decides")
	case *automount:
		return true, kubeInferred(field, true)
	default:
		return false, kubeObserved(field, false)
	}
}

// kubeSecretEnvironment lists the Secret objects injected as variables. It
// holds object names only.
func kubeSecretEnvironment(container kubeContainer) []string {
	names := map[string]bool{}
	for _, entry := range container.EnvFrom {
		if entry.SecretRef != nil {
			names[entry.SecretRef.Name] = true
		}
	}
	for _, entry := range container.Env {
		if ref, ok := entry.ValueFrom["secretKeyRef"].(map[string]any); ok {
			name, _ := ref["name"].(string)
			names[name] = true
		}
	}
	out := make([]string, 0, len(names))
	for name := range names {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func kubePrivilegedSiblings(pod kubePod, name string) []string {
	var out []string
	for _, group := range [][]kubeContainer{pod.Spec.Containers, pod.Spec.InitContainers, pod.Spec.EphemeralContainers} {
		for _, container := range group {
			if container.Name != name && container.SecurityContext != nil && boolValue(container.SecurityContext.Privileged) {
				out = append(out, container.Name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// kubeToleratesControlPlane reports whether a toleration matches the NoSchedule
// taint that kubeadm puts on control-plane nodes, which has an empty value.
func kubeToleratesControlPlane(tolerations []kubeToleration) bool {
	for _, toleration := range tolerations {
		if toleration.Effect != "" && toleration.Effect != "NoSchedule" {
			continue
		}
		switch toleration.Key {
		case "":
			if toleration.Operator == "Exists" {
				return true
			}
		case "node-role.kubernetes.io/control-plane", "node-role.kubernetes.io/master":
			if toleration.Operator == "Exists" || toleration.Value == "" {
				return true
			}
		}
	}
	return false
}

func kubeSELinuxType(pod *kubePodSecurityContext, container *kubeSecurityContext) string {
	if container != nil && container.SELinuxOptions != nil {
		return container.SELinuxOptions.Type
	}
	if pod != nil && pod.SELinuxOptions != nil {
		return pod.SELinuxOptions.Type
	}
	return ""
}

func kubeHostProcess(pod *kubePodSecurityContext, container *kubeSecurityContext) bool {
	if container != nil && container.WindowsOptions != nil && container.WindowsOptions.HostProcess != nil {
		return *container.WindowsOptions.HostProcess
	}
	return pod != nil && pod.WindowsOptions != nil && boolValue(pod.WindowsOptions.HostProcess)
}

func kubeGroups(pod *kubePodSecurityContext, container *kubeSecurityContext, user string) (string, []string, snapshot.Observation) {
	var group *int64
	supplemental := []string{}
	if pod != nil {
		group = pod.RunAsGroup
		supplemental = groupIDs(pod.Groups)
	}
	if container != nil && container.RunAsGroup != nil {
		group = container.RunAsGroup
	}
	if group != nil {
		primary := strconv.FormatInt(*group, 10)
		return primary, supplemental, kubeObserved("workload.group",
			map[string]any{"primary": primary, "supplemental": supplemental})
	}
	primary := ""
	if user == "0" {
		primary = "0"
	}
	return primary, supplemental, groupObservation("", primary, supplemental, "kubectl get pod")
}

func kubeCommandObservation(container kubeContainer) snapshot.Observation {
	switch {
	case container.Command != nil && container.Args != nil:
		return kubeObserved("workload.command", len(container.Command)+len(container.Args))
	case container.Command != nil:
		// Kubernetes ignores the image arguments when command is set.
		return kubeObserved("workload.command", len(container.Command))
	case container.Args != nil:
		return kubeInferred("workload.command", len(container.Args))
	default:
		return kubeUnavailable("workload.command", "the command line is inherited from the uninspected image")
	}
}

func parseKubeQuantity(value string) int64 {
	value = strings.TrimSpace(strings.ToUpper(value))
	if value == "" {
		return 0
	}
	multiplier := int64(1)
	numberText := value
	switch {
	case strings.HasSuffix(value, "GI"):
		numberText, multiplier = strings.TrimSuffix(value, "GI"), 1<<30
	case strings.HasSuffix(value, "MI"):
		numberText, multiplier = strings.TrimSuffix(value, "MI"), 1<<20
	case strings.HasSuffix(value, "KI"):
		numberText, multiplier = strings.TrimSuffix(value, "KI"), 1<<10
	case strings.HasSuffix(value, "G"):
		numberText, multiplier = strings.TrimSuffix(value, "G"), 1_000_000_000
	case strings.HasSuffix(value, "M"):
		numberText, multiplier = strings.TrimSuffix(value, "M"), 1_000_000
	}
	number, err := strconv.ParseFloat(numberText, 64)
	if err != nil {
		return 0
	}
	return int64(number * float64(multiplier))
}

func parseKubeCPU(value string) int64 {
	value = strings.TrimSpace(value)
	multiplier := 1e9
	if strings.HasSuffix(value, "m") {
		multiplier = 1e6
		value = strings.TrimSuffix(value, "m")
	}
	number, err := strconv.ParseFloat(value, 64)
	if err != nil {
		return 0
	}
	return int64(number * float64(multiplier))
}

func runtimeClass(pod kubePod) string {
	if pod.Spec.RuntimeClassName != nil {
		return *pod.Spec.RuntimeClassName
	}
	return ""
}

func boolValue(value *bool) bool { return value != nil && *value }

func kubeImageID(value string) string {
	return strings.TrimPrefix(strings.TrimSpace(value), "containerd://")
}

func kubeImageIDObservation(value string) snapshot.Observation {
	if kubeImageID(value) == "" {
		return kubeUnavailable("image.id", "container image status does not provide an image ID")
	}
	return kubeObserved("image.id", value)
}

func normalizeKubeProfileType(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func kubeMountPropagation(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "bidirectional":
		return "rshared"
	case "hosttocontainer":
		return "rslave"
	case "none":
		return "rprivate"
	default:
		return ""
	}
}

func namespaceMode(host bool) string {
	if host {
		return "host"
	}
	return "pod"
}

func kubeObserved(field string, value any) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationObserved, Value: value,
		Source: "kubectl get pod", Confidence: snapshot.ConfidenceDefinitive,
	}
}

func kubeInferred(field string, value ...any) snapshot.Observation {
	var inferred any
	if len(value) > 0 {
		inferred = value[0]
	}
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationInferred, Value: inferred,
		Source: "kubectl get pod", Confidence: snapshot.ConfidenceMedium,
		Detail: "pod declaration and status do not expose full runtime behavior",
	}
}

func kubeUnsupported(field string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationNotRequested,
		Source: "kubectl get pod", Confidence: snapshot.ConfidenceMedium,
		Detail: "field is not available from pod JSON",
	}
}

func kubeUnavailable(field, detail string) snapshot.Observation {
	return snapshot.Observation{
		Field: field, State: snapshot.ObservationUnsupported,
		Source: "kubectl get pod", Confidence: snapshot.ConfidenceMedium, Detail: detail,
	}
}
