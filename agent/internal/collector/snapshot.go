// Package collector собирает факты о демоне, образах и контейнерах Docker.
//
// Результат сбора — неизменяемый снимок (Snapshot), по которому затем
// независимо вычисляются правила. Разделение сбора и проверки позволяет
// тестировать правила на зафиксированных снимках без работающего демона.
package collector

import (
	"bufio"
	"bytes"
	"strings"
	"time"

	"dockcis/agent/internal/dockerapi"
)

// Endpoint описывает, как агент подключился к демону.
type Endpoint struct {
	Host       string `json:"host"`
	Transport  string `json:"transport"`
	TLS        bool   `json:"tls"`
	APIVersion string `json:"api_version"`
}

// ClientEnv — параметры окружения агента, относящиеся к бенчмарку.
type ClientEnv struct {
	ContentTrust bool `json:"content_trust"`
}

// Daemon — факты о демоне Docker.
type Daemon struct {
	Version   dockerapi.Version
	Info      dockerapi.Info
	Bridge    *dockerapi.Network // nil, если сеть bridge не найдена
	InfoOK    bool               // /info получен; иначе правила демона дают ERROR
	BridgeErr bool               // сеть bridge не удалось запросить (не путать с отсутствием)
}

// HasSecurityOption проверяет наличие опции вида "name=apparmor".
func (d *Daemon) HasSecurityOption(name string) bool {
	for _, opt := range d.Info.SecurityOptions {
		if opt == "name="+name || strings.HasPrefix(opt, "name="+name+",") {
			return true
		}
	}
	return false
}

// Image — факты об одном образе.
type Image struct {
	Inspect      dockerapi.ImageInspect
	History      []dockerapi.HistoryItem
	HistoryErr   string // история не получена: правила 4.7, 4.9 дают ERROR
	OSRelease    map[string]string
	OSReleaseErr string
}

// Name возвращает человекочитаемое имя образа (первый тег или короткий ID).
func (i *Image) Name() string {
	if len(i.Inspect.RepoTags) > 0 && i.Inspect.RepoTags[0] != "<none>:<none>" {
		return i.Inspect.RepoTags[0]
	}
	return ShortID(i.Inspect.ID)
}

// Labels возвращает метки образа.
func (i *Image) Labels() map[string]string {
	if i.Inspect.Config == nil {
		return nil
	}
	return i.Inspect.Config.Labels
}

// Container — факты об одном контейнере.
type Container struct {
	Inspect        dockerapi.ContainerJSON
	Processes      []string
	ProcessesKnown bool
	// ImageLabels — метки образа контейнера: метка исключения, унаследованная
	// от образа, не считается решением администратора.
	ImageLabels map[string]string
}

// Name возвращает имя контейнера без ведущего "/".
func (c *Container) Name() string {
	if n := strings.TrimPrefix(c.Inspect.Name, "/"); n != "" {
		return n
	}
	return ShortID(c.Inspect.ID)
}

// Running сообщает, запущен ли контейнер.
func (c *Container) Running() bool {
	return c.Inspect.State != nil && c.Inspect.State.Running
}

// HostConfig возвращает HostConfig, не допуская nil.
func (c *Container) HostConfig() dockerapi.HostConfig {
	if c.Inspect.HostConfig == nil {
		return dockerapi.HostConfig{}
	}
	return *c.Inspect.HostConfig
}

// Labels возвращает метки контейнера.
func (c *Container) Labels() map[string]string {
	if c.Inspect.Config == nil {
		return nil
	}
	return c.Inspect.Config.Labels
}

// Snapshot — полный набор собранных фактов.
type Snapshot struct {
	CollectedAt time.Time
	Endpoint    Endpoint
	Env         ClientEnv
	Daemon      Daemon
	Images      []Image
	Containers  []Container
	Errors      []string
}

// ShortID сокращает идентификатор sha256:abcdef... до 12 символов.
func ShortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// ParseOSRelease разбирает файл os-release (KEY=value, значения в кавычках).
func ParseOSRelease(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		out[strings.TrimSpace(key)] = value
	}
	return out
}
