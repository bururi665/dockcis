package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"dockcis/agent/internal/collector"
	"dockcis/agent/internal/dockerapi"
	"dockcis/agent/internal/rules"
)

func sampleSnapshot() *collector.Snapshot {
	return &collector.Snapshot{
		Endpoint: collector.Endpoint{Host: "npipe:////./pipe/docker_engine", Transport: "npipe", APIVersion: "1.47"},
		Daemon: collector.Daemon{
			Version: dockerapi.Version{Version: "27.3.1"},
			Info:    dockerapi.Info{Name: "docker-desktop", OperatingSystem: "Docker Desktop"},
		},
		Images: []collector.Image{{
			Inspect:   dockerapi.ImageInspect{ID: "sha256:abc", RepoTags: []string{"nginx:1.27"}, Config: &dockerapi.ContainerConfig{User: "nginx"}},
			OSRelease: map[string]string{"ID": "alpine", "VERSION_ID": "3.20.3"},
		}},
		Containers: []collector.Container{{Inspect: dockerapi.ContainerJSON{
			ID: "c1", Name: "/web", Image: "sha256:abc",
			Config: &dockerapi.ContainerConfig{Image: "nginx:1.27"},
			State:  &dockerapi.ContainerState{Status: "running", Running: true},
		}}},
	}
}

func sampleFindings() []rules.Finding {
	return []rules.Finding{
		{RuleID: "5.5", Title: "privileged", Severity: rules.SeverityCritical, Status: rules.StatusFail,
			Target: rules.Target{Kind: rules.ScopeContainer, Name: "web"}},
		{RuleID: "5.11", Title: "memory", Severity: rules.SeverityMedium, Status: rules.StatusFail,
			Target: rules.Target{Kind: rules.ScopeContainer, Name: "web"}},
		{RuleID: "5.13", Title: "ro", Severity: rules.SeverityMedium, Status: rules.StatusPass},
	}
}

func TestBuildReport(t *testing.T) {
	start := time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC)
	r := Build(sampleSnapshot(), sampleFindings(), start, start.Add(1500*time.Millisecond))
	if r.Schema != Schema || r.DurationMS != 1500 {
		t.Fatalf("заголовок отчёта: %+v", r)
	}
	if r.Host.ServerVersion != "27.3.1" || r.Host.Transport != "npipe" {
		t.Fatalf("сведения о хосте: %+v", r.Host)
	}
	if len(r.Inventory.Images) != 1 || r.Inventory.Images[0].OSRelease["ID"] != "alpine" || r.Inventory.Images[0].User != "nginx" {
		t.Fatalf("инвентаризация образов: %+v", r.Inventory.Images)
	}
	if c := r.Inventory.Containers[0]; c.Name != "web" || c.Image != "nginx:1.27" || !c.Running {
		t.Fatalf("инвентаризация контейнеров: %+v", c)
	}
	if r.Summary["FAIL"] != 2 || r.Summary["PASS"] != 1 {
		t.Fatalf("сводка: %v", r.Summary)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"schema"`, `"findings"`, `"rule_id"`, `"os_release"`, `"errors":[]`} {
		if !bytes.Contains(raw, []byte(key)) {
			t.Errorf("в JSON нет %s", key)
		}
	}
}

func TestEmptyReportHasArrays(t *testing.T) {
	r := Build(&collector.Snapshot{}, nil, time.Now(), time.Now())
	raw, _ := json.Marshal(r)
	if !bytes.Contains(raw, []byte(`"findings":[]`)) || !bytes.Contains(raw, []byte(`"containers":[]`)) {
		t.Fatalf("пустые списки должны сериализоваться как [], а не null: %s", raw)
	}
}

func TestHasFailuresAtLeast(t *testing.T) {
	f := sampleFindings()
	if !HasFailuresAtLeast(f, rules.SeverityCritical) {
		t.Error("есть critical FAIL")
	}
	if HasFailuresAtLeast(f[1:], rules.SeverityHigh) {
		t.Error("medium не должен срабатывать на пороге high")
	}
}

func TestWriteText(t *testing.T) {
	var buf bytes.Buffer
	r := Build(sampleSnapshot(), sampleFindings(), time.Now(), time.Now())
	r.Errors = []string{"образ x: сбой"}
	if err := WriteText(&buf, r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"FAIL=2", "5.5", "critical", "container:web", "ошибка сбора"} {
		if !strings.Contains(out, want) {
			t.Errorf("в текстовом отчёте нет %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "5.13") {
		t.Error("пройденные проверки не должны попадать в список нарушений")
	}
}
