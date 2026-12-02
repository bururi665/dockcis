package dockerapi

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func tarWith(t *testing.T, hdr *tar.Header, body []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if len(body) > 0 {
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// fakeDaemon имитирует минимальный набор эндпоинтов Docker Engine API.
type fakeDaemon struct {
	mu       sync.Mutex
	paths    []string
	removed  []string
	archives map[string][]byte // путь в образе -> tar
}

func (f *fakeDaemon) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		f.mu.Unlock()
		switch {
		case r.URL.Path == "/version":
			_ = json.NewEncoder(w).Encode(Version{Version: "27.3.1", APIVersion: "1.45"})
		case r.URL.Path == "/v1.45/info":
			_ = json.NewEncoder(w).Encode(Info{Name: "test-host", Driver: "overlay2", SecurityOptions: []string{"name=seccomp,profile=builtin"}})
		case r.URL.Path == "/v1.45/containers/json":
			if r.URL.Query().Get("all") != "1" {
				t.Errorf("ожидался all=1, запрос %s", r.URL.RawQuery)
			}
			_ = json.NewEncoder(w).Encode([]ContainerSummary{{ID: "abc", Names: []string{"/web"}}})
		case r.URL.Path == "/v1.45/containers/missing/json":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"No such container: missing"}`))
		case r.URL.Path == "/v1.45/containers/create" && r.Method == http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["Image"] != "sha256:img" {
				t.Errorf("неверный образ при создании: %v", body["Image"])
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "probe1"})
		case r.URL.Path == "/v1.45/containers/probe1/archive":
			data, ok := f.archives[r.URL.Query().Get("path")]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"not found"}`))
				return
			}
			_, _ = w.Write(data)
		case r.URL.Path == "/v1.45/containers/probe1" && r.Method == http.MethodDelete:
			f.mu.Lock()
			f.removed = append(f.removed, "probe1")
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("unexpected " + r.URL.Path))
		}
	})
}

func newTestClient(t *testing.T, f *fakeDaemon) *Client {
	t.Helper()
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	c := NewWithHTTPClient(srv.URL, srv.Client())
	if err := c.Negotiate(context.Background()); err != nil {
		t.Fatalf("Negotiate: %v", err)
	}
	return c
}

func TestNegotiatePicksLowerVersion(t *testing.T) {
	c := newTestClient(t, &fakeDaemon{})
	if c.APIVersion() != "1.45" {
		t.Fatalf("версия API = %q, ожидалась 1.45 (ниже MaxAPIVersion)", c.APIVersion())
	}
	info, err := c.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "test-host" || info.Driver != "overlay2" {
		t.Fatalf("неверно разобран /info: %+v", info)
	}
}

func TestListContainersAll(t *testing.T) {
	c := newTestClient(t, &fakeDaemon{})
	list, err := c.ListContainers(context.Background(), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Names[0] != "/web" {
		t.Fatalf("неверный список: %+v", list)
	}
}

func TestAPIErrorNotFound(t *testing.T) {
	c := newTestClient(t, &fakeDaemon{})
	_, err := c.InspectContainer(context.Background(), "missing")
	if !IsNotFound(err) {
		t.Fatalf("ожидалась ошибка 404, получено %v", err)
	}
	if !strings.Contains(err.Error(), "No such container") {
		t.Fatalf("сообщение демона потеряно: %v", err)
	}
}

func TestReadFileFromImageFollowsSymlink(t *testing.T) {
	f := &fakeDaemon{archives: map[string][]byte{
		"/etc/os-release": tarWith(t, &tar.Header{Name: "os-release", Typeflag: tar.TypeSymlink, Linkname: "../usr/lib/os-release"}, nil),
		"/usr/lib/os-release": tarWith(t, &tar.Header{Name: "os-release", Typeflag: tar.TypeReg, Mode: 0o644, Size: 9},
			[]byte("ID=debian")),
	}}
	c := newTestClient(t, f)
	data, err := c.ReadFileFromImage(context.Background(), "sha256:img", "/etc/os-release", 1024)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "ID=debian" {
		t.Fatalf("содержимое = %q", data)
	}
	if len(f.removed) != 1 {
		t.Fatalf("временный контейнер не удалён: %v", f.removed)
	}
}

func TestReadFileFromImageRemovesProbeOnError(t *testing.T) {
	f := &fakeDaemon{archives: map[string][]byte{}}
	c := newTestClient(t, f)
	if _, err := c.ReadFileFromImage(context.Background(), "sha256:img", "/etc/os-release", 1024); err == nil {
		t.Fatal("ожидалась ошибка для отсутствующего файла")
	}
	if len(f.removed) != 1 {
		t.Fatal("временный контейнер должен удаляться и при ошибке")
	}
}

func TestFirstTarEntryLimits(t *testing.T) {
	big := tarWith(t, &tar.Header{Name: "f", Typeflag: tar.TypeReg, Size: 100}, bytes.Repeat([]byte("x"), 100))
	if _, _, err := firstTarEntry(bytes.NewReader(big), 10); err == nil {
		t.Fatal("файл больше лимита должен отклоняться")
	}
	dir := tarWith(t, &tar.Header{Name: "d/", Typeflag: tar.TypeDir}, nil)
	if _, _, err := firstTarEntry(bytes.NewReader(dir), 10); err == nil {
		t.Fatal("каталог не является файлом")
	}
	if _, _, err := firstTarEntry(strings.NewReader("garbage"), 10); err == nil {
		t.Fatal("повреждённый архив должен давать ошибку")
	}
}

func TestNewSchemes(t *testing.T) {
	cases := []struct {
		host      string
		transport string
		wantErr   bool
	}{
		{"unix:///var/run/docker.sock", "unix", false},
		{"npipe:////./pipe/docker_engine", "npipe", false},
		{"tcp://10.0.0.5:2375", "tcp", false},
		{"ftp://example", "", true},
	}
	for _, tc := range cases {
		c, err := New(Options{Host: tc.host})
		if tc.wantErr {
			if err == nil {
				t.Errorf("%s: ожидалась ошибка", tc.host)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", tc.host, err)
			continue
		}
		if c.Transport() != tc.transport {
			t.Errorf("%s: транспорт %s, ожидался %s", tc.host, c.Transport(), tc.transport)
		}
		if c.TLS() {
			t.Errorf("%s: TLS не запрашивался", tc.host)
		}
	}
}

func TestNewTLSMissingCerts(t *testing.T) {
	if _, err := New(Options{Host: "tcp://h:2376", TLSVerify: true, CertPath: t.TempDir()}); err == nil {
		t.Fatal("без ca.pem клиент TLS создаваться не должен")
	}
	c, err := New(Options{Host: "https://h:2376"})
	if err != nil || !c.TLS() {
		t.Fatalf("схема https должна включать TLS: %v", err)
	}
}

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.43", "1.47", -1},
		{"1.47", "1.47", 0},
		{"27.3.1", "27.3", 1},
		{"20.10.24", "23.0.0", -1},
		{"25.0.5-rc1", "25.0.5", 0},
	}
	for _, tc := range cases {
		if got := CompareVersions(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareVersions(%s, %s) = %d, ожидалось %d", tc.a, tc.b, got, tc.want)
		}
	}
}
