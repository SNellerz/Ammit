package docker

// Info is the daemon-level data returned by GET /info.
type Info struct {
	ServerVersion        string             `json:"ServerVersion"`
	SecurityOptions      []string           `json:"SecurityOptions"`
	CgroupVersion        string             `json:"CgroupVersion"`
	CgroupDriver         string             `json:"CgroupDriver"`
	LiveRestoreEnabled   bool               `json:"LiveRestoreEnabled"`
	ExperimentalBuild    bool               `json:"ExperimentalBuild"`
	LoggingDriver        string             `json:"LoggingDriver"`
	DefaultRuntime       string             `json:"DefaultRuntime"`
	Runtimes             map[string]Runtime `json:"Runtimes"`
	KernelVersion        string             `json:"KernelVersion"`
	OperatingSystem      string             `json:"OperatingSystem"`
	Warnings             []string           `json:"Warnings"`
	RegistryConfig       RegistryConfig     `json:"RegistryConfig"`
	Swarm                SwarmInfo          `json:"Swarm"`
	AuthorizationPlugins []string           `json:"AuthorizationPlugins"`
	HTTPProxy            string             `json:"HttpProxy"`
	HTTPSProxy           string             `json:"HttpsProxy"`
	NoProxy              string             `json:"NoProxy"`
	RootDir              string             `json:"DockerRootDir"`
	UsernsRemap          bool               `json:"UsernsRemap"`
	MemoryLimit          bool               `json:"MemoryLimit"`
	SwapLimit            bool               `json:"SwapLimit"`
	OomKillDisable       bool               `json:"OomKillDisable"`
	IPv4Forwarding       bool               `json:"IPv4Forwarding"`
	CPUCFSPeriod         bool               `json:"CpuCfsPeriod"`
	CPUCFSQuota          bool               `json:"CpuCfsQuota"`
	CPUShares            bool               `json:"CPUShares"`
	CPUSet               bool               `json:"CPUSet"`
	PidsLimit            bool               `json:"PidsLimit"`
	KernelMemoryTCP      bool               `json:"KernelMemoryTCP"`
	BridgeNfIptables     bool               `json:"BridgeNfIptables"`
	BridgeNfIP6tables    bool               `json:"BridgeNfIP6tables"`
	NEventsListener      int                `json:"NEventsListener"`
	NCPU                 int                `json:"NCPU"`
	MemTotal             int64              `json:"MemTotal"`
}

type Runtime struct {
	Path string   `json:"path"`
	Args []string `json:"runtimeArgs,omitempty"`
}

type RegistryConfig struct {
	InsecureRegistryCIDRs []string `json:"InsecureRegistryCIDRs"`
	IndexConfigs          map[string]struct {
		Name     string   `json:"Name"`
		Mirrors  []string `json:"Mirrors"`
		Secure   bool     `json:"Secure"`
		Official bool     `json:"Official"`
	} `json:"IndexConfigs"`
}

type SwarmInfo struct {
	LocalNodeState   string `json:"LocalNodeState"`
	ControlAvailable bool   `json:"ControlAvailable"`
	Error            string `json:"Error"`
}

// Inspection models the subset of GET /containers/{id}/json we care about.
// Fields we don't model are simply ignored by the JSON decoder.
type Inspection struct {
	ID              string   `json:"Id"`
	Name            string   `json:"Name"`
	Created         string   `json:"Created"`
	Path            string   `json:"Path"`
	Args            []string `json:"Args"`
	AppArmorProfile string   `json:"AppArmorProfile"`
	Platform        string   `json:"Platform"`
	Driver          string   `json:"Driver"`
	MaskedPaths     []string `json:"MaskedPaths"`
	ReadonlyPaths   []string `json:"ReadonlyPaths"`

	State struct {
		Status     string `json:"Status"`
		Running    bool   `json:"Running"`
		Paused     bool   `json:"Paused"`
		Restarting bool   `json:"Restarting"`
		OOMKilled  bool   `json:"OOMKilled"`
		Dead       bool   `json:"Dead"`
		Pid        int    `json:"Pid"`
		ExitCode   int    `json:"ExitCode"`
		Error      string `json:"Error"`
		StartedAt  string `json:"StartedAt"`
		Health     *struct {
			Status        string `json:"Status"`
			FailingStreak int    `json:"FailingStreak"`
		} `json:"Health"`
	} `json:"State"`

	Image  string `json:"Image"`
	Config struct {
		Hostname     string              `json:"Hostname"`
		User         string              `json:"User"`
		Env          []string            `json:"Env"`
		Cmd          []string            `json:"Cmd"`
		Image        string              `json:"Image"`
		Entrypoint   []string            `json:"Entrypoint"`
		WorkingDir   string              `json:"WorkingDir"`
		Labels       map[string]string   `json:"Labels"`
		ExposedPorts map[string]struct{} `json:"ExposedPorts"`
		StopSignal   string              `json:"StopSignal"`
		OnBuild      []string            `json:"OnBuild"`
		Healthcheck  *struct {
			Test []string `json:"Test"`
		} `json:"Healthcheck"`
	} `json:"Config"`

	HostConfig struct {
		Privileged     bool              `json:"Privileged"`
		NetworkMode    string            `json:"NetworkMode"`
		PidMode        string            `json:"PidMode"`
		IpcMode        string            `json:"IpcMode"`
		UTSMode        string            `json:"UTSMode"`
		UsernsMode     string            `json:"UsernsMode"`
		CgroupnsMode   string            `json:"CgroupnsMode"`
		PidsLimit      *int64            `json:"PidsLimit"`
		OomKillDisable *bool             `json:"OomKillDisable"`
		OomScoreAdj    int64             `json:"OomScoreAdj"`
		Sysctls        map[string]string `json:"Sysctls"`
		LogConfig      struct {
			Type   string            `json:"Type"`
			Config map[string]string `json:"Config"`
		} `json:"LogConfig"`
		Runtime       string   `json:"Runtime"`
		MaskedPaths   []string `json:"MaskedPaths"`
		ReadonlyPaths []string `json:"ReadonlyPaths"`
		Ulimits       []struct {
			Name string `json:"Name"`
			Soft int64  `json:"Soft"`
			Hard int64  `json:"Hard"`
		} `json:"Ulimits"`
		DeviceCgroupRules []string `json:"DeviceCgroupRules"`
		DeviceRequests    []struct {
			Driver       string            `json:"Driver"`
			Count        int               `json:"Count"`
			DeviceIDs    []string          `json:"DeviceIDs"`
			Capabilities [][]string        `json:"Capabilities"`
			Options      map[string]string `json:"Options"`
		} `json:"DeviceRequests"`
		PublishAllPorts bool              `json:"PublishAllPorts"`
		Init            *bool             `json:"Init"`
		GroupAdd        []string          `json:"GroupAdd"`
		ExtraHosts      []string          `json:"ExtraHosts"`
		Tmpfs           map[string]string `json:"Tmpfs"`
		ShmSize         int64             `json:"ShmSize"`
		CgroupParent    string            `json:"CgroupParent"`
		VolumesFrom     []string          `json:"VolumesFrom"`
		CapAdd          []string          `json:"CapAdd"`
		CapDrop         []string          `json:"CapDrop"`
		ReadonlyRootfs  bool              `json:"ReadonlyRootfs"`
		SecurityOpt     []string          `json:"SecurityOpt"`
		Memory          int64             `json:"Memory"`
		NanoCpus        int64             `json:"NanoCpus"`
		CPUPeriod       int64             `json:"CpuPeriod"`
		CPUQuota        int64             `json:"CpuQuota"`
		RestartPolicy   struct {
			Name string `json:"Name"`
		} `json:"RestartPolicy"`
		Binds        []string                 `json:"Binds"`
		PortBindings map[string][]PortBinding `json:"PortBindings"`
		Devices      []struct {
			PathOnHost        string `json:"PathOnHost"`
			PathInContainer   string `json:"PathInContainer"`
			CgroupPermissions string `json:"CgroupPermissions"`
		} `json:"Devices"`
	} `json:"HostConfig"`

	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		Mode        string `json:"Mode"`
		RW          bool   `json:"RW"`
		Propagation string `json:"Propagation"`
	} `json:"Mounts"`

	NetworkSettings struct {
		IPAddress string `json:"IPAddress"`
		Networks  map[string]struct {
			IPAddress   string `json:"IPAddress"`
			Gateway     string `json:"Gateway"`
			MacAddress  string `json:"MacAddress"`
			NetworkID   string `json:"NetworkID"`
			IPPrefixLen int    `json:"IPPrefixLen"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

// ImageInspection is the subset of GET /images/{id}/json used for image
// provenance and age checks.
type ImageInspection struct {
	ID           string   `json:"Id"`
	RepoTags     []string `json:"RepoTags"`
	RepoDigests  []string `json:"RepoDigests"`
	Created      string   `json:"Created"`
	Architecture string   `json:"Architecture"`
	Os           string   `json:"Os"`
	Config       struct {
		User   string            `json:"User"`
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
	} `json:"Config"`
}

// PortBinding is one host-side binding of a published container port.
type PortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

// StatsSample models the single-shot stats payload. cgroup v1 and v2 daemons
// both populate these fields.
type StatsSample struct {
	Read string `json:"read"`

	MemoryStats struct {
		Usage uint64 `json:"usage"`
		Limit uint64 `json:"limit"`
		Stats struct {
			// cgroup v1
			Cache uint64 `json:"cache"`
			Rss   uint64 `json:"rss"`
			// cgroup v2
			InactiveFile uint64 `json:"inactive_file"`
			AnonV2       uint64 `json:"anon"`
			FileV2       uint64 `json:"file"`
		} `json:"stats"`
	} `json:"memory_stats"`

	CPUStats    cpuStats `json:"cpu_stats"`
	PreCPUStats cpuStats `json:"precpu_stats"`

	BlkioStats struct {
		IoServiceBytesRecursive []blkioEntry `json:"io_service_bytes_recursive"`
	} `json:"blkio_stats"`

	Networks map[string]struct {
		RxBytes   uint64 `json:"rx_bytes"`
		TxBytes   uint64 `json:"tx_bytes"`
		RxPackets uint64 `json:"rx_packets"`
		TxPackets uint64 `json:"tx_packets"`
		RxErrors  uint64 `json:"rx_errors"`
		TxErrors  uint64 `json:"tx_errors"`
		RxDropped uint64 `json:"rx_dropped"`
		TxDropped uint64 `json:"tx_dropped"`
	} `json:"networks"`
}

type cpuStats struct {
	CPUUsage struct {
		TotalUsage  uint64   `json:"total_usage"`
		PercpuUsage []uint64 `json:"percpu_usage"`
	} `json:"cpu_usage"`
	SystemCPUUsage uint64 `json:"system_cpu_usage"`
	OnlineCPUs     uint32 `json:"online_cpus"`
}

type blkioEntry struct {
	Major uint64 `json:"major"`
	Minor uint64 `json:"minor"`
	Op    string `json:"op"`
	Value uint64 `json:"value"`
}
