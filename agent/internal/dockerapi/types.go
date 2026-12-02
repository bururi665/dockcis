package dockerapi

// Структуры описывают только поля, которые читает аудит. Имена полей
// совпадают с JSON Docker Engine API (encoding/json сопоставляет их без
// учёта регистра), теги указаны там, где имя в Go отличается.

// Version — ответ GET /version.
type Version struct {
	Version       string `json:"Version"`
	APIVersion    string `json:"ApiVersion"`
	MinAPIVersion string `json:"MinAPIVersion"`
	Os            string `json:"Os"`
	Arch          string `json:"Arch"`
	KernelVersion string `json:"KernelVersion"`
	Experimental  bool   `json:"Experimental"`
}

// Info — ответ GET /info.
type Info struct {
	ID                 string          `json:"ID"`
	Name               string          `json:"Name"`
	ServerVersion      string          `json:"ServerVersion"`
	OperatingSystem    string          `json:"OperatingSystem"`
	OSType             string          `json:"OSType"`
	KernelVersion      string          `json:"KernelVersion"`
	Driver             string          `json:"Driver"`
	LoggingDriver      string          `json:"LoggingDriver"`
	CgroupDriver       string          `json:"CgroupDriver"`
	CgroupVersion      string          `json:"CgroupVersion"`
	DockerRootDir      string          `json:"DockerRootDir"`
	Containers         int             `json:"Containers"`
	ContainersRunning  int             `json:"ContainersRunning"`
	Images             int             `json:"Images"`
	Debug              bool            `json:"Debug"`
	ExperimentalBuild  bool            `json:"ExperimentalBuild"`
	LiveRestoreEnabled bool            `json:"LiveRestoreEnabled"`
	SecurityOptions    []string        `json:"SecurityOptions"`
	Swarm              SwarmInfo       `json:"Swarm"`
	RegistryConfig     *RegistryConfig `json:"RegistryConfig"`
	Plugins            PluginsInfo     `json:"Plugins"`
}

// SwarmInfo — состояние узла Swarm.
type SwarmInfo struct {
	LocalNodeState string `json:"LocalNodeState"`
}

// RegistryConfig — настройки реестров демона.
type RegistryConfig struct {
	InsecureRegistryCIDRs []string               `json:"InsecureRegistryCIDRs"`
	IndexConfigs          map[string]IndexConfig `json:"IndexConfigs"`
}

// IndexConfig — параметры одного реестра.
type IndexConfig struct {
	Name     string `json:"Name"`
	Secure   bool   `json:"Secure"`
	Official bool   `json:"Official"`
}

// PluginsInfo — подключённые плагины демона.
type PluginsInfo struct {
	Authorization []string `json:"Authorization"`
	Log           []string `json:"Log"`
	Network       []string `json:"Network"`
	Volume        []string `json:"Volume"`
}

// ContainerSummary — элемент ответа GET /containers/json.
type ContainerSummary struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	Command string            `json:"Command"`
	State   string            `json:"State"`
	Status  string            `json:"Status"`
	Labels  map[string]string `json:"Labels"`
}

// ContainerJSON — ответ GET /containers/{id}/json.
type ContainerJSON struct {
	ID              string           `json:"Id"`
	Name            string           `json:"Name"`
	Created         string           `json:"Created"`
	Path            string           `json:"Path"`
	Args            []string         `json:"Args"`
	Image           string           `json:"Image"`
	AppArmorProfile string           `json:"AppArmorProfile"`
	State           *ContainerState  `json:"State"`
	Config          *ContainerConfig `json:"Config"`
	HostConfig      *HostConfig      `json:"HostConfig"`
	Mounts          []MountPoint     `json:"Mounts"`
	NetworkSettings *NetworkSettings `json:"NetworkSettings"`
}

// ContainerState — состояние контейнера.
type ContainerState struct {
	Status  string  `json:"Status"`
	Running bool    `json:"Running"`
	Health  *Health `json:"Health"`
}

// Health — результат HEALTHCHECK во время работы.
type Health struct {
	Status        string `json:"Status"`
	FailingStreak int    `json:"FailingStreak"`
}

// ContainerConfig — переносимая часть конфигурации (из образа и docker run).
type ContainerConfig struct {
	User         string              `json:"User"`
	Image        string              `json:"Image"`
	Env          []string            `json:"Env"`
	Labels       map[string]string   `json:"Labels"`
	ExposedPorts map[string]struct{} `json:"ExposedPorts"`
	Healthcheck  *HealthConfig       `json:"Healthcheck"`
	Entrypoint   []string            `json:"Entrypoint"`
	Cmd          []string            `json:"Cmd"`
}

// HealthConfig — инструкция HEALTHCHECK.
type HealthConfig struct {
	Test []string `json:"Test"`
}

// HostConfig — параметры запуска, зависящие от хоста.
type HostConfig struct {
	Privileged     bool                     `json:"Privileged"`
	CapAdd         []string                 `json:"CapAdd"`
	CapDrop        []string                 `json:"CapDrop"`
	SecurityOpt    []string                 `json:"SecurityOpt"`
	NetworkMode    string                   `json:"NetworkMode"`
	PidMode        string                   `json:"PidMode"`
	IpcMode        string                   `json:"IpcMode"`
	UTSMode        string                   `json:"UTSMode"`
	UsernsMode     string                   `json:"UsernsMode"`
	CgroupParent   string                   `json:"CgroupParent"`
	ReadonlyRootfs bool                     `json:"ReadonlyRootfs"`
	Memory         int64                    `json:"Memory"`
	CPUShares      int64                    `json:"CpuShares"`
	NanoCPUs       int64                    `json:"NanoCpus"`
	CPUQuota       int64                    `json:"CpuQuota"`
	PidsLimit      *int64                   `json:"PidsLimit"`
	RestartPolicy  RestartPolicy            `json:"RestartPolicy"`
	Devices        []DeviceMapping          `json:"Devices"`
	Ulimits        []Ulimit                 `json:"Ulimits"`
	PortBindings   map[string][]PortBinding `json:"PortBindings"`
	PublishAll     bool                     `json:"PublishAllPorts"`
	Binds          []string                 `json:"Binds"`
}

// RestartPolicy — политика перезапуска.
type RestartPolicy struct {
	Name              string `json:"Name"`
	MaximumRetryCount int    `json:"MaximumRetryCount"`
}

// DeviceMapping — проброшенное устройство хоста.
type DeviceMapping struct {
	PathOnHost        string `json:"PathOnHost"`
	PathInContainer   string `json:"PathInContainer"`
	CgroupPermissions string `json:"CgroupPermissions"`
}

// Ulimit — ограничение ресурса процесса.
type Ulimit struct {
	Name string `json:"Name"`
	Soft int64  `json:"Soft"`
	Hard int64  `json:"Hard"`
}

// PortBinding — публикация порта на хосте.
type PortBinding struct {
	HostIP   string `json:"HostIp"`
	HostPort string `json:"HostPort"`
}

// MountPoint — смонтированный том или каталог.
type MountPoint struct {
	Type        string `json:"Type"`
	Name        string `json:"Name"`
	Source      string `json:"Source"`
	Destination string `json:"Destination"`
	Mode        string `json:"Mode"`
	RW          bool   `json:"RW"`
	Propagation string `json:"Propagation"`
}

// NetworkSettings — сетевые параметры работающего контейнера.
type NetworkSettings struct {
	Ports map[string][]PortBinding `json:"Ports"`
}

// TopResult — ответ GET /containers/{id}/top.
type TopResult struct {
	Titles    []string   `json:"Titles"`
	Processes [][]string `json:"Processes"`
}

// ImageSummary — элемент ответа GET /images/json.
type ImageSummary struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
	Created     int64    `json:"Created"`
	Size        int64    `json:"Size"`
}

// ImageInspect — ответ GET /images/{name}/json.
type ImageInspect struct {
	ID           string           `json:"Id"`
	RepoTags     []string         `json:"RepoTags"`
	RepoDigests  []string         `json:"RepoDigests"`
	Created      string           `json:"Created"`
	Os           string           `json:"Os"`
	Architecture string           `json:"Architecture"`
	Size         int64            `json:"Size"`
	Config       *ContainerConfig `json:"Config"`
}

// HistoryItem — слой образа и создавшая его инструкция.
type HistoryItem struct {
	ID        string   `json:"Id"`
	Created   int64    `json:"Created"`
	CreatedBy string   `json:"CreatedBy"`
	Tags      []string `json:"Tags"`
	Size      int64    `json:"Size"`
	Comment   string   `json:"Comment"`
}

// Network — ответ GET /networks/{id}.
type Network struct {
	ID      string            `json:"Id"`
	Name    string            `json:"Name"`
	Driver  string            `json:"Driver"`
	Options map[string]string `json:"Options"`
}
