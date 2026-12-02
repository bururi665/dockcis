package scan

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"dockcis/agent/internal/dockerapi"
	"dockcis/agent/internal/rules"
)

// fakeEngine — HTTP-имитация демона Docker с одним образом и одним
// небезопасным контейнером; проверяет полный путь scan.Runner.Run.
func fakeEngine(t *testing.T) *httptest.Server {
	t.Helper()
	routes := map[string]any{
		"/version":                 dockerapi.Version{Version: "27.3.1", APIVersion: "1.47"},
		"/v1.47/version":           dockerapi.Version{Version: "27.3.1", APIVersion: "1.47"},
		"/v1.47/info":              dockerapi.Info{ID: "D1", Name: "fake", Driver: "overlay2", LoggingDriver: "json-file"},
		"/v1.47/networks/bridge":   dockerapi.Network{Name: "bridge", Options: map[string]string{}},
		"/v1.47/containers/json":   []dockerapi.ContainerSummary{{ID: "c1", Names: []string{"/legacy"}}},
		"/v1.47/images/json":       []dockerapi.ImageSummary{{ID: "sha256:img"}},
		"/v1.47/containers/c1/top": dockerapi.TopResult{Titles: []string{"CMD"}, Processes: [][]string{{"sh"}}},
		"/v1.47/containers/c1/json": dockerapi.ContainerJSON{
			ID: "c1", Name: "/legacy",
			State:      &dockerapi.ContainerState{Running: true},
			Config:     &dockerapi.ContainerConfig{Image: "legacy:latest"},
			HostConfig: &dockerapi.HostConfig{Privileged: true, NetworkMode: "host"},
		},
		"/v1.47/images/sha256:img/json": dockerapi.ImageInspect{
			ID: "sha256:img", RepoTags: []string{"legacy:latest"}, Created: "2026-01-01T00:00:00Z",
			Config: &dockerapi.ContainerConfig{},
		},
		"/v1.47/images/sha256:img/history": []dockerapi.HistoryItem{{CreatedBy: "CMD [\"sh\"]"}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v, ok := routes[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
			return
		}
		_ = json.NewEncoder(w).Encode(v)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestRunnerEndToEnd(t *testing.T) {
	srv := fakeEngine(t)
	host := "tcp://" + strings.TrimPrefix(srv.URL, "http://")
	rep, err := Runner{Docker: dockerapi.Options{Host: host}, Workers: 2}.Run(context.Background(), Request{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Host.Name != "fake" || rep.Host.APIVersion != "1.47" || rep.Host.Transport != "tcp" {
		t.Fatalf("сведения о хосте: %+v", rep.Host)
	}
	if len(rep.Inventory.Images) != 1 || len(rep.Inventory.Containers) != 1 {
		t.Fatalf("инвентаризация: %+v", rep.Inventory)
	}
	status := map[string]rules.Status{}
	for _, f := range rep.Findings {
		if f.Target.Kind == rules.ScopeContainer {
			status[f.RuleID] = f.Status
		}
		if f.RuleID == "2.7" && f.Status != rules.StatusFail {
			t.Errorf("TCP без TLS должен давать FAIL по 2.7, получено %s", f.Status)
		}
	}
	if status["5.5"] != rules.StatusFail || status["5.10"] != rules.StatusFail {
		t.Fatalf("нарушения контейнера не найдены: %v", status)
	}
}

func TestRunnerOnlyImages(t *testing.T) {
	srv := fakeEngine(t)
	host := "tcp://" + strings.TrimPrefix(srv.URL, "http://")
	no := false
	rep, err := Runner{Docker: dockerapi.Options{Host: host}}.Run(context.Background(), Request{Containers: &no})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Inventory.Containers) != 0 || len(rep.Inventory.Images) != 1 {
		t.Fatalf("флаг containers=false не учтён: %+v", rep.Inventory)
	}
}

func TestRunnerBadHost(t *testing.T) {
	if _, err := (Runner{Docker: dockerapi.Options{Host: "gopher://x"}}).Run(context.Background(), Request{}); err == nil {
		t.Fatal("ожидалась ошибка схемы")
	}
}
