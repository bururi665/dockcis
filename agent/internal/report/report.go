// Package report формирует итоговый JSON-отчёт агента (схема dockcis.report/v1),
// который принимает Python-анализатор, и краткую текстовую сводку для консоли.
package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"dockcis/agent/internal/buildinfo"
	"dockcis/agent/internal/collector"
	"dockcis/agent/internal/rules"
)

// Schema — идентификатор формата отчёта; меняется при несовместимых правках.
const Schema = "dockcis.report/v1"

// Report — результат одного сканирования.
type Report struct {
	Schema     string          `json:"schema"`
	Tool       Tool            `json:"tool"`
	Benchmark  string          `json:"benchmark"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt time.Time       `json:"finished_at"`
	DurationMS int64           `json:"duration_ms"`
	Host       Host            `json:"host"`
	Inventory  Inventory       `json:"inventory"`
	Summary    map[string]int  `json:"summary"`
	Findings   []rules.Finding `json:"findings"`
	Errors     []string        `json:"errors"`
}

// Tool — сведения об агенте.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Host — сведения о проверенном демоне.
type Host struct {
	Name            string   `json:"name"`
	ServerVersion   string   `json:"server_version"`
	APIVersion      string   `json:"api_version"`
	OperatingSystem string   `json:"operating_system"`
	OSType          string   `json:"os_type"`
	Kernel          string   `json:"kernel"`
	Endpoint        string   `json:"endpoint"`
	Transport       string   `json:"transport"`
	TLS             bool     `json:"tls"`
	SecurityOptions []string `json:"security_options"`
}

// Inventory — перечень проверенных объектов.
type Inventory struct {
	Images     []ImageInfo     `json:"images"`
	Containers []ContainerInfo `json:"containers"`
}

// ImageInfo — сведения об образе для анализатора (в том числе os-release
// для проверки срока поддержки базового дистрибутива).
type ImageInfo struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Tags           []string          `json:"tags"`
	Created        string            `json:"created"`
	SizeBytes      int64             `json:"size_bytes"`
	OS             string            `json:"os"`
	Architecture   string            `json:"architecture"`
	User           string            `json:"user"`
	OSRelease      map[string]string `json:"os_release,omitempty"`
	OSReleaseError string            `json:"os_release_error,omitempty"`
}

// ContainerInfo — сведения о контейнере.
type ContainerInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Image   string `json:"image"`
	ImageID string `json:"image_id"`
	State   string `json:"state"`
	Running bool   `json:"running"`
}

// Build собирает отчёт из снимка и результатов проверок.
func Build(snap *collector.Snapshot, findings []rules.Finding, started, finished time.Time) Report {
	r := Report{
		Schema:     Schema,
		Tool:       Tool{Name: "dockcis-agent", Version: buildinfo.Version},
		Benchmark:  rules.Benchmark,
		StartedAt:  started.UTC(),
		FinishedAt: finished.UTC(),
		DurationMS: finished.Sub(started).Milliseconds(),
		Host: Host{
			Name:            snap.Daemon.Info.Name,
			ServerVersion:   firstNonEmpty(snap.Daemon.Version.Version, snap.Daemon.Info.ServerVersion),
			APIVersion:      firstNonEmpty(snap.Endpoint.APIVersion, snap.Daemon.Version.APIVersion),
			OperatingSystem: snap.Daemon.Info.OperatingSystem,
			OSType:          snap.Daemon.Info.OSType,
			Kernel:          snap.Daemon.Info.KernelVersion,
			Endpoint:        snap.Endpoint.Host,
			Transport:       snap.Endpoint.Transport,
			TLS:             snap.Endpoint.TLS,
			SecurityOptions: snap.Daemon.Info.SecurityOptions,
		},
		Findings: findings,
		Errors:   snap.Errors,
		Summary:  Summarize(findings),
	}
	if r.Findings == nil {
		r.Findings = []rules.Finding{}
	}
	if r.Errors == nil {
		r.Errors = []string{}
	}
	r.Inventory.Images = make([]ImageInfo, 0, len(snap.Images))
	for i := range snap.Images {
		img := &snap.Images[i]
		info := ImageInfo{
			ID:             img.Inspect.ID,
			Name:           img.Name(),
			Tags:           img.Inspect.RepoTags,
			Created:        img.Inspect.Created,
			SizeBytes:      img.Inspect.Size,
			OS:             img.Inspect.Os,
			Architecture:   img.Inspect.Architecture,
			OSRelease:      img.OSRelease,
			OSReleaseError: img.OSReleaseErr,
		}
		if img.Inspect.Config != nil {
			info.User = img.Inspect.Config.User
		}
		r.Inventory.Images = append(r.Inventory.Images, info)
	}
	r.Inventory.Containers = make([]ContainerInfo, 0, len(snap.Containers))
	for i := range snap.Containers {
		c := &snap.Containers[i]
		info := ContainerInfo{ID: c.Inspect.ID, Name: c.Name(), ImageID: c.Inspect.Image, Running: c.Running()}
		if c.Inspect.Config != nil {
			info.Image = c.Inspect.Config.Image
		}
		if c.Inspect.State != nil {
			info.State = c.Inspect.State.Status
		}
		r.Inventory.Containers = append(r.Inventory.Containers, info)
	}
	return r
}

// Summarize считает результаты по статусам.
func Summarize(findings []rules.Finding) map[string]int {
	out := map[string]int{}
	for _, f := range findings {
		out[string(f.Status)]++
	}
	return out
}

// HasFailuresAtLeast сообщает о нарушениях с критичностью не ниже threshold;
// используется для кода возврата в CI.
func HasFailuresAtLeast(findings []rules.Finding, threshold rules.Severity) bool {
	min := rules.SeverityRank(threshold)
	for _, f := range findings {
		if f.Status == rules.StatusFail && rules.SeverityRank(f.Severity) >= min {
			return true
		}
	}
	return false
}

// WriteText печатает сводку для человека: итоги и список нарушений.
func WriteText(w io.Writer, r Report) error {
	fmt.Fprintf(w, "%s %s — %s\n", r.Tool.Name, r.Tool.Version, r.Benchmark)
	fmt.Fprintf(w, "Демон: %s, Docker %s (API %s), %s\n", r.Host.Name, r.Host.ServerVersion, r.Host.APIVersion, r.Host.OperatingSystem)
	fmt.Fprintf(w, "Объекты: образов %d, контейнеров %d; время %d мс\n\n",
		len(r.Inventory.Images), len(r.Inventory.Containers), r.DurationMS)

	statuses := make([]string, 0, len(r.Summary))
	for s := range r.Summary {
		statuses = append(statuses, s)
	}
	sort.Strings(statuses)
	parts := make([]string, 0, len(statuses))
	for _, s := range statuses {
		parts = append(parts, fmt.Sprintf("%s=%d", s, r.Summary[s]))
	}
	fmt.Fprintf(w, "Итог: %s\n\n", strings.Join(parts, " "))

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ПРАВИЛО\tКРИТ.\tОБЪЕКТ\tНЕВЫПОЛНЕННОЕ ТРЕБОВАНИЕ")
	for _, f := range r.Findings {
		if f.Status != rules.StatusFail {
			continue
		}
		fmt.Fprintf(tw, "%s\t%s\t%s:%s\t%s\n", f.RuleID, f.Severity, f.Target.Kind, f.Target.Name, f.Title)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	for _, e := range r.Errors {
		fmt.Fprintf(w, "ошибка сбора: %s\n", e)
	}
	return nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
