package dockerapi

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"time"
)

// ProbeLabel помечает временные контейнеры агента: по ней их можно найти,
// если агент был аварийно остановлен до удаления.
const ProbeLabel = "org.dockcis.probe"

// ProbeEntrypoint — несуществующая точка входа временного контейнера: такой
// контейнер невозможно запустить.
const ProbeEntrypoint = "/dockcis-probe-never-started"

const maxSymlinkHops = 4

// CreateProbe создаёт из образа контейнер, который никогда не запускается.
// Он нужен только для чтения файловой системы образа через /archive.
func (c *Client) CreateProbe(ctx context.Context, image string) (string, error) {
	body := map[string]any{
		"Image":           image,
		"Entrypoint":      []string{ProbeEntrypoint},
		"Cmd":             []string{},
		"Labels":          map[string]string{ProbeLabel: "1"},
		"NetworkDisabled": true,
		"HostConfig":      map[string]any{"NetworkMode": "none"},
	}
	var out struct {
		ID string `json:"Id"`
	}
	if err := c.do(ctx, http.MethodPost, "/containers/create", nil, body, &out, true); err != nil {
		return "", err
	}
	if out.ID == "" {
		return "", errors.New("демон не вернул идентификатор контейнера")
	}
	c.probesMu.Lock()
	if c.probes == nil {
		c.probes = map[string]bool{}
	}
	c.probes[out.ID] = true
	c.probesMu.Unlock()
	return out.ID, nil
}

// IsProbe сообщает, что контейнер создан этим клиентом как временный.
// Фильтрация только по метке недопустима: метку может поставить кто угодно,
// чтобы скрыть контейнер от аудита.
func (c *Client) IsProbe(id string) bool {
	c.probesMu.Lock()
	defer c.probesMu.Unlock()
	return c.probes[id]
}

// RemoveContainer принудительно удаляет контейнер вместе с анонимными томами.
func (c *Client) RemoveContainer(ctx context.Context, id string) error {
	q := url.Values{"force": {"1"}, "v": {"1"}}
	return c.do(ctx, http.MethodDelete, "/containers/"+url.PathEscape(id), q, nil, nil, true)
}

// ReadFileFromImage читает небольшой текстовый файл (например, /etc/os-release)
// из образа, разрешая до maxSymlinkHops символических ссылок.
func (c *Client) ReadFileFromImage(ctx context.Context, image, filePath string, maxSize int64) ([]byte, error) {
	id, err := c.CreateProbe(ctx, image)
	if err != nil {
		return nil, err
	}
	defer func() {
		// Удаление выполняется даже при отменённом ctx, иначе останется мусор.
		rmCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = c.RemoveContainer(rmCtx, id)
	}()

	current := filePath
	for hop := 0; hop <= maxSymlinkHops; hop++ {
		data, link, err := c.readArchiveEntry(ctx, id, current, maxSize)
		if err != nil || link == "" {
			return data, err
		}
		if !path.IsAbs(link) {
			link = path.Join(path.Dir(current), link)
		}
		current = link
	}
	return nil, fmt.Errorf("%s: слишком длинная цепочка символических ссылок", filePath)
}

// readArchiveEntry возвращает содержимое файла или цель символической ссылки.
func (c *Client) readArchiveEntry(ctx context.Context, id, filePath string, maxSize int64) ([]byte, string, error) {
	q := url.Values{"path": {filePath}}
	resp, err := c.request(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/archive", q, nil, true)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	return firstTarEntry(resp.Body, maxSize)
}

// firstTarEntry разбирает первый элемент tar-потока, ограничивая размер.
func firstTarEntry(r io.Reader, maxSize int64) ([]byte, string, error) {
	tr := tar.NewReader(r)
	hdr, err := tr.Next()
	if err != nil {
		return nil, "", fmt.Errorf("чтение архива: %w", err)
	}
	switch hdr.Typeflag {
	case tar.TypeSymlink:
		return nil, hdr.Linkname, nil
	case tar.TypeReg:
		if hdr.Size > maxSize {
			return nil, "", fmt.Errorf("%s: файл больше %d байт", hdr.Name, maxSize)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxSize))
		return data, "", err
	default:
		return nil, "", fmt.Errorf("%s: не обычный файл (тип %c)", hdr.Name, hdr.Typeflag)
	}
}
