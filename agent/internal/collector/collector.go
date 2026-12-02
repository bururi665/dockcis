package collector

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"dockcis/agent/internal/dockerapi"
)

// maxOSReleaseBytes — os-release занимает сотни байт; больший файл подозрителен.
const maxOSReleaseBytes = 64 << 10

var osReleasePaths = []string{"/etc/os-release", "/usr/lib/os-release"}

// API — подмножество dockerapi.Client, которое использует сборщик.
// Интерфейс позволяет подменять демон в модульных тестах.
type API interface {
	Version(ctx context.Context) (dockerapi.Version, error)
	Info(ctx context.Context) (dockerapi.Info, error)
	InspectNetwork(ctx context.Context, name string) (dockerapi.Network, error)
	ListContainers(ctx context.Context, all bool) ([]dockerapi.ContainerSummary, error)
	InspectContainer(ctx context.Context, id string) (dockerapi.ContainerJSON, error)
	ContainerTop(ctx context.Context, id string) (dockerapi.TopResult, error)
	ListImages(ctx context.Context) ([]dockerapi.ImageSummary, error)
	InspectImage(ctx context.Context, ref string) (dockerapi.ImageInspect, error)
	ImageHistory(ctx context.Context, ref string) ([]dockerapi.HistoryItem, error)
	ReadFileFromImage(ctx context.Context, image, path string, maxSize int64) ([]byte, error)
}

// Options управляет объёмом сбора.
type Options struct {
	Images         bool     // проверять образы
	Containers     bool     // проверять контейнеры
	Deep           bool     // читать os-release из образов (создаёт временные контейнеры)
	Workers        int      // число параллельных горутин
	ImageRefs      []string // если задано — только эти образы
	ContainerNames []string // если задано — только эти контейнеры
	Endpoint       Endpoint
	Env            ClientEnv
}

// Collect собирает снимок. Ошибки отдельных объектов не прерывают сбор,
// а попадают в Snapshot.Errors: частичный отчёт полезнее, чем никакого.
func Collect(ctx context.Context, api API, opts Options) *Snapshot {
	if opts.Workers <= 0 {
		opts.Workers = 8
	}
	snap := &Snapshot{CollectedAt: time.Now().UTC(), Endpoint: opts.Endpoint, Env: opts.Env}
	var mu sync.Mutex
	addErr := func(format string, args ...any) {
		mu.Lock()
		snap.Errors = append(snap.Errors, fmt.Sprintf(format, args...))
		mu.Unlock()
	}

	collectDaemon(ctx, api, &snap.Daemon, addErr)

	var wg sync.WaitGroup
	if opts.Containers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snap.Containers = collectContainers(ctx, api, opts, addErr)
		}()
	}
	if opts.Images {
		wg.Add(1)
		go func() {
			defer wg.Done()
			snap.Images = collectImages(ctx, api, opts, addErr)
		}()
	}
	wg.Wait()
	return snap
}

func collectDaemon(ctx context.Context, api API, d *Daemon, addErr func(string, ...any)) {
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		v, err := api.Version(ctx)
		if err != nil {
			addErr("версия демона: %v", err)
			return
		}
		d.Version = v
	}()
	go func() {
		defer wg.Done()
		info, err := api.Info(ctx)
		if err != nil {
			addErr("docker info: %v", err)
			return
		}
		d.Info = info
		d.InfoOK = true
	}()
	go func() {
		defer wg.Done()
		n, err := api.InspectNetwork(ctx, "bridge")
		if err != nil {
			if !dockerapi.IsNotFound(err) {
				addErr("сеть bridge: %v", err)
				d.BridgeErr = true
			}
			return
		}
		d.Bridge = &n
	}()
	wg.Wait()
}

func collectContainers(ctx context.Context, api API, opts Options, addErr func(string, ...any)) []Container {
	list, err := api.ListContainers(ctx, true)
	if err != nil {
		addErr("список контейнеров: %v", err)
		return nil
	}
	ids := make([]string, 0, len(list))
	for _, c := range list {
		// Временные контейнеры самого агента (режим deep) не аудируются.
		if isOwnProbe(api, c) {
			continue
		}
		if len(opts.ContainerNames) > 0 && !matchesAny(c, opts.ContainerNames) {
			continue
		}
		ids = append(ids, c.ID)
	}

	imageLabels := newLabelCache(api)
	results, errs := ParallelMap(ctx, ids, opts.Workers, func(ctx context.Context, id string) (*Container, error) {
		inspect, err := api.InspectContainer(ctx, id)
		if err != nil {
			if dockerapi.IsNotFound(err) {
				return nil, nil // контейнер удалён между list и inspect
			}
			return nil, err
		}
		c := &Container{Inspect: inspect, ImageLabels: imageLabels.get(ctx, inspect.Image)}
		if c.Running() {
			if top, err := api.ContainerTop(ctx, id); err == nil {
				c.Processes = commandsFromTop(top)
				c.ProcessesKnown = true
			}
		}
		return c, nil
	})

	out := make([]Container, 0, len(results))
	for i, c := range results {
		if errs[i] != nil {
			addErr("контейнер %s: %v", ShortID(ids[i]), errs[i])
			continue
		}
		if c != nil {
			out = append(out, *c)
		}
	}
	return out
}

func collectImages(ctx context.Context, api API, opts Options, addErr func(string, ...any)) []Image {
	refs := opts.ImageRefs
	if len(refs) == 0 {
		list, err := api.ListImages(ctx)
		if err != nil {
			addErr("список образов: %v", err)
			return nil
		}
		for _, img := range list {
			refs = append(refs, img.ID)
		}
	}

	results, errs := ParallelMap(ctx, refs, opts.Workers, func(ctx context.Context, ref string) (*Image, error) {
		inspect, err := api.InspectImage(ctx, ref)
		if err != nil {
			return nil, err
		}
		img := &Image{Inspect: inspect}
		if hist, err := api.ImageHistory(ctx, inspect.ID); err == nil {
			img.History = hist
		} else {
			img.HistoryErr = err.Error()
			addErr("история образа %s: %v", ref, err)
		}
		if opts.Deep {
			img.OSRelease, img.OSReleaseErr = readOSRelease(ctx, api, inspect.ID)
		}
		return img, nil
	})

	out := make([]Image, 0, len(results))
	for i, img := range results {
		if errs[i] != nil {
			addErr("образ %s: %v", refs[i], errs[i])
			continue
		}
		if img != nil {
			out = append(out, *img)
		}
	}
	return out
}

func readOSRelease(ctx context.Context, api API, imageID string) (map[string]string, string) {
	var lastErr error
	for _, p := range osReleasePaths {
		data, err := api.ReadFileFromImage(ctx, imageID, p, maxOSReleaseBytes)
		if err == nil {
			return ParseOSRelease(data), ""
		}
		lastErr = err
	}
	return nil, lastErr.Error()
}

// commandsFromTop извлекает колонку команды из ответа /top (CMD или COMMAND).
func commandsFromTop(top dockerapi.TopResult) []string {
	col := -1
	for i, t := range top.Titles {
		if t == "CMD" || t == "COMMAND" {
			col = i
		}
	}
	out := make([]string, 0, len(top.Processes))
	for _, p := range top.Processes {
		if col >= 0 && col < len(p) {
			out = append(out, p[col])
		} else if len(p) > 0 {
			out = append(out, p[len(p)-1])
		}
	}
	return out
}

// probeChecker реализует dockerapi.Client: знает ID созданных им временных контейнеров.
type probeChecker interface {
	IsProbe(id string) bool
}

// isOwnProbe отсеивает только собственные временные контейнеры агента: созданные
// этим процессом или оставшиеся после аварийной остановки (метка, состояние
// created и несуществующая точка входа — такой контейнер нельзя запустить).
func isOwnProbe(api API, c dockerapi.ContainerSummary) bool {
	if pc, ok := api.(probeChecker); ok && pc.IsProbe(c.ID) {
		return true
	}
	return c.Labels[dockerapi.ProbeLabel] != "" && c.State == "created" &&
		strings.HasPrefix(c.Command, dockerapi.ProbeEntrypoint)
}

// labelCache запрашивает метки каждого образа один раз за сканирование.
type labelCache struct {
	api API
	mu  sync.Mutex
	m   map[string]map[string]string
}

func newLabelCache(api API) *labelCache {
	return &labelCache{api: api, m: map[string]map[string]string{}}
}

func (lc *labelCache) get(ctx context.Context, imageID string) map[string]string {
	lc.mu.Lock()
	if v, ok := lc.m[imageID]; ok {
		lc.mu.Unlock()
		return v
	}
	lc.mu.Unlock()
	var labels map[string]string
	if img, err := lc.api.InspectImage(ctx, imageID); err == nil && img.Config != nil {
		labels = img.Config.Labels
	}
	lc.mu.Lock()
	lc.m[imageID] = labels
	lc.mu.Unlock()
	return labels
}

var hexRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)

func matchesAny(c dockerapi.ContainerSummary, names []string) bool {
	for _, want := range names {
		// по префиксу ID сравниваются только строки, похожие на ID: иначе имя
		// из hex-символов (db, cafe) захватило бы посторонние контейнеры
		if hexRe.MatchString(want) && strings.HasPrefix(c.ID, want) {
			return true
		}
		for _, n := range c.Names {
			if strings.TrimPrefix(n, "/") == strings.TrimPrefix(want, "/") {
				return true
			}
		}
	}
	return false
}

// ParallelMap применяет fn к элементам items не более чем в workers горутинах
// и сохраняет порядок результатов. Необработанные из-за отмены контекста
// элементы получают ошибку ctx.Err().
func ParallelMap[T, R any](ctx context.Context, items []T, workers int, fn func(context.Context, T) (R, error)) ([]R, []error) {
	results := make([]R, len(items))
	errs := make([]error, len(items))
	done := make([]bool, len(items))
	if workers <= 0 {
		workers = 1
	}
	if workers > len(items) {
		workers = len(items)
	}

	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i], errs[i] = fn(ctx, items[i])
				done[i] = true
			}
		}()
	}

feed:
	for i := range items {
		select {
		case jobs <- i:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	for i := range items {
		if !done[i] {
			errs[i] = ctx.Err()
		}
	}
	return results, errs
}
