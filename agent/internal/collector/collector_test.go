package collector

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"dockcis/agent/internal/dockerapi"
)

// fakeAPI — подмена демона для модульных тестов сборщика.
type fakeAPI struct {
	containers map[string]dockerapi.ContainerJSON
	summaries  []dockerapi.ContainerSummary
	images     map[string]dockerapi.ImageInspect
	osRelease  map[string]string
	failImage  string
	topCalls   atomic.Int32
	latency    time.Duration
}

func (f *fakeAPI) sleep() {
	if f.latency > 0 {
		time.Sleep(f.latency)
	}
}

func (f *fakeAPI) Version(context.Context) (dockerapi.Version, error) {
	return dockerapi.Version{Version: "27.3.1", APIVersion: "1.47"}, nil
}

func (f *fakeAPI) Info(context.Context) (dockerapi.Info, error) {
	return dockerapi.Info{Name: "host", LoggingDriver: "json-file"}, nil
}

func (f *fakeAPI) InspectNetwork(context.Context, string) (dockerapi.Network, error) {
	return dockerapi.Network{Name: "bridge", Options: map[string]string{"com.docker.network.bridge.enable_icc": "true"}}, nil
}

func (f *fakeAPI) ListContainers(context.Context, bool) ([]dockerapi.ContainerSummary, error) {
	return f.summaries, nil
}

func (f *fakeAPI) InspectContainer(_ context.Context, id string) (dockerapi.ContainerJSON, error) {
	f.sleep()
	c, ok := f.containers[id]
	if !ok {
		return c, &dockerapi.APIError{StatusCode: 404, Message: "no such container"}
	}
	return c, nil
}

func (f *fakeAPI) ContainerTop(context.Context, string) (dockerapi.TopResult, error) {
	f.topCalls.Add(1)
	return dockerapi.TopResult{
		Titles:    []string{"UID", "PID", "CMD"},
		Processes: [][]string{{"root", "1", "nginx: master process"}, {"root", "7", "/usr/sbin/sshd -D"}},
	}, nil
}

func (f *fakeAPI) ListImages(context.Context) ([]dockerapi.ImageSummary, error) {
	out := make([]dockerapi.ImageSummary, 0, len(f.images))
	for id := range f.images {
		out = append(out, dockerapi.ImageSummary{ID: id})
	}
	return out, nil
}

func (f *fakeAPI) InspectImage(_ context.Context, ref string) (dockerapi.ImageInspect, error) {
	f.sleep()
	if ref == f.failImage {
		return dockerapi.ImageInspect{}, errors.New("сбой демона")
	}
	return f.images[ref], nil
}

func (f *fakeAPI) ImageHistory(context.Context, string) ([]dockerapi.HistoryItem, error) {
	return []dockerapi.HistoryItem{{CreatedBy: "RUN apt-get update"}}, nil
}

func (f *fakeAPI) ReadFileFromImage(_ context.Context, image, path string, _ int64) ([]byte, error) {
	if data, ok := f.osRelease[image+path]; ok {
		return []byte(data), nil
	}
	return nil, errors.New("no such file")
}

func newFake() *fakeAPI {
	running := &dockerapi.ContainerState{Running: true, Status: "running"}
	return &fakeAPI{
		summaries: []dockerapi.ContainerSummary{
			{ID: "c1", Names: []string{"/web"}},
			{ID: "c2", Names: []string{"/db"}},
			{ID: "gone", Names: []string{"/gone"}},
			{ID: "probe", Names: []string{"/probe"}, Labels: map[string]string{dockerapi.ProbeLabel: "1"}},
		},
		containers: map[string]dockerapi.ContainerJSON{
			"c1": {ID: "c1", Name: "/web", State: running},
			"c2": {ID: "c2", Name: "/db", State: &dockerapi.ContainerState{Status: "exited"}},
		},
		images: map[string]dockerapi.ImageInspect{
			"sha256:aaa": {ID: "sha256:aaa", RepoTags: []string{"nginx:1.27"}},
			"sha256:bbb": {ID: "sha256:bbb", RepoTags: []string{"debian:12"}},
		},
		osRelease: map[string]string{
			"sha256:aaa/etc/os-release":     "ID=alpine\nVERSION_ID=3.20.3\n",
			"sha256:bbb/usr/lib/os-release": "ID=debian\nVERSION_ID=\"12\"\n",
		},
	}
}

func TestCollectContainers(t *testing.T) {
	f := newFake()
	snap := Collect(context.Background(), f, Options{Containers: true, Workers: 4})
	if len(snap.Containers) != 2 {
		t.Fatalf("ожидалось 2 контейнера (удалённый и probe пропущены), получено %d", len(snap.Containers))
	}
	if len(snap.Errors) != 0 {
		t.Fatalf("исчезнувший контейнер не должен давать ошибку: %v", snap.Errors)
	}
	if f.topCalls.Load() != 1 {
		t.Fatalf("процессы запрашиваются только у запущенных, вызовов: %d", f.topCalls.Load())
	}
	for _, c := range snap.Containers {
		if c.Name() == "web" && (!c.ProcessesKnown || c.Processes[1] != "/usr/sbin/sshd -D") {
			t.Fatalf("неверно разобран /top: %+v", c.Processes)
		}
	}
	if snap.Daemon.Info.Name != "host" || snap.Daemon.Bridge == nil {
		t.Fatal("сведения о демоне не собраны")
	}
}

func TestCollectContainerFilter(t *testing.T) {
	snap := Collect(context.Background(), newFake(), Options{Containers: true, ContainerNames: []string{"db"}})
	if len(snap.Containers) != 1 || snap.Containers[0].Name() != "db" {
		t.Fatalf("фильтр по имени не сработал: %+v", snap.Containers)
	}
}

func TestCollectImagesDeep(t *testing.T) {
	snap := Collect(context.Background(), newFake(), Options{Images: true, Deep: true, Workers: 2})
	if len(snap.Images) != 2 {
		t.Fatalf("ожидалось 2 образа, получено %d", len(snap.Images))
	}
	got := map[string]string{}
	for _, img := range snap.Images {
		got[img.Name()] = img.OSRelease["ID"] + " " + img.OSRelease["VERSION_ID"]
		if len(img.History) != 1 {
			t.Fatalf("история образа не собрана")
		}
	}
	if got["nginx:1.27"] != "alpine 3.20.3" || got["debian:12"] != "debian 12" {
		t.Fatalf("os-release разобран неверно (в т.ч. запасной путь): %v", got)
	}
}

func TestCollectImageErrorIsPartial(t *testing.T) {
	f := newFake()
	f.failImage = "sha256:bbb"
	snap := Collect(context.Background(), f, Options{Images: true})
	if len(snap.Images) != 1 || len(snap.Errors) != 1 {
		t.Fatalf("сбой одного образа не должен прерывать сбор: образов %d, ошибок %v", len(snap.Images), snap.Errors)
	}
}

func TestParallelMapKeepsOrderAndRunsConcurrently(t *testing.T) {
	items := make([]int, 40)
	for i := range items {
		items[i] = i
	}
	var inFlight, peak atomic.Int32
	start := time.Now()
	res, errs := ParallelMap(context.Background(), items, 8, func(_ context.Context, v int) (int, error) {
		n := inFlight.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
		inFlight.Add(-1)
		return v * v, nil
	})
	elapsed := time.Since(start)
	for i, v := range res {
		if errs[i] != nil || v != i*i {
			t.Fatalf("элемент %d: %d, %v", i, v, errs[i])
		}
	}
	if peak.Load() > 8 || peak.Load() < 2 {
		t.Fatalf("параллелизм вне диапазона: пик %d", peak.Load())
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("40 задач по 10 мс в 8 потоках заняли %v", elapsed)
	}
}

func TestParallelMapCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, errs := ParallelMap(ctx, []int{1, 2, 3}, 1, func(context.Context, int) (int, error) { return 0, nil })
	cancelled := 0
	for _, err := range errs {
		if errors.Is(err, context.Canceled) {
			cancelled++
		}
	}
	if cancelled == 0 {
		t.Fatal("необработанные элементы должны получить ошибку отмены")
	}
}

func TestParseOSRelease(t *testing.T) {
	m := ParseOSRelease([]byte("# comment\nNAME=\"Ubuntu\"\nVERSION_ID='22.04'\nID=ubuntu\nbroken line\n"))
	if m["NAME"] != "Ubuntu" || m["VERSION_ID"] != "22.04" || m["ID"] != "ubuntu" || len(m) != 3 {
		t.Fatalf("неверный разбор: %v", m)
	}
}

func TestShortIDAndNames(t *testing.T) {
	if ShortID("sha256:0123456789abcdef") != "0123456789ab" {
		t.Fatal("ShortID")
	}
	img := Image{Inspect: dockerapi.ImageInspect{ID: "sha256:0123456789abcdef", RepoTags: []string{"<none>:<none>"}}}
	if img.Name() != "0123456789ab" {
		t.Fatalf("образ без тега должен называться по ID: %s", img.Name())
	}
	c := Container{}
	if c.Running() || c.HostConfig().Privileged {
		t.Fatal("пустой контейнер должен обрабатываться без паники")
	}
}

func BenchmarkCollect(b *testing.B) {
	f := newFake()
	for i := 0; i < 50; i++ {
		id := "x" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		f.summaries = append(f.summaries, dockerapi.ContainerSummary{ID: id})
		f.containers[id] = dockerapi.ContainerJSON{ID: id, Name: "/" + id}
	}
	f.latency = time.Millisecond
	for _, workers := range []int{1, 8} {
		b.Run("workers="+string(rune('0'+workers)), func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				Collect(context.Background(), f, Options{Containers: true, Images: true, Workers: workers})
			}
		})
	}
}

func TestProbeLabelCannotHideContainer(t *testing.T) {
	f := newFake()
	f.summaries = []dockerapi.ContainerSummary{
		{ID: "evil", Names: []string{"/evil"}, State: "running", Labels: map[string]string{dockerapi.ProbeLabel: "1"}},
		{ID: "leftover", Names: []string{"/x"}, State: "created", Command: dockerapi.ProbeEntrypoint,
			Labels: map[string]string{dockerapi.ProbeLabel: "1"}},
	}
	f.containers["evil"] = dockerapi.ContainerJSON{ID: "evil", Name: "/evil", State: &dockerapi.ContainerState{Running: true}}
	snap := Collect(context.Background(), f, Options{Containers: true})
	if len(snap.Containers) != 1 || snap.Containers[0].Name() != "evil" {
		t.Fatalf("запущенный контейнер с меткой probe должен аудироваться: %+v", snap.Containers)
	}
}

func TestNameFilterDoesNotMatchIDPrefix(t *testing.T) {
	f := newFake()
	f.summaries = []dockerapi.ContainerSummary{{ID: "db0123456789abcdef", Names: []string{"/web"}}}
	f.containers["db0123456789abcdef"] = dockerapi.ContainerJSON{ID: "db0123456789abcdef", Name: "/web"}
	if snap := Collect(context.Background(), f, Options{Containers: true, ContainerNames: []string{"db"}}); len(snap.Containers) != 0 {
		t.Fatal("имя db не должно совпадать с префиксом ID")
	}
	if snap := Collect(context.Background(), f, Options{Containers: true, ContainerNames: []string{"db0123456789"}}); len(snap.Containers) != 1 {
		t.Fatal("12-символьный префикс ID должен работать")
	}
}
