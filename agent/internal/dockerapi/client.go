// Package dockerapi реализует минимальный клиент Docker Engine API.
//
// Клиент умеет только то, что нужно для аудита: читать сведения о демоне,
// образах, контейнерах и сетях, а также создавать временный (никогда не
// запускаемый) контейнер, чтобы прочитать файл из образа. Отказ от
// официального SDK сокращает дерево зависимостей агента до одного модуля
// (go-winio для именованных каналов Windows).
package dockerapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MaxAPIVersion — старшая версия API, под которую описаны структуры.
	MaxAPIVersion = "1.47"
	// MinAPIVersion — младшая версия API, в которой есть все читаемые поля.
	MinAPIVersion = "1.41"

	defaultUnixSocket = "unix:///var/run/docker.sock"
	defaultNamedPipe  = "npipe:////./pipe/docker_engine"

	// maxResponseBytes ограничивает размер ответа, чтобы скомпрометированный
	// или неисправный демон не мог исчерпать память агента.
	maxResponseBytes = 64 << 20
)

// Options описывает подключение к демону в терминах переменных DOCKER_*.
type Options struct {
	Host      string        // DOCKER_HOST: unix://, npipe://, tcp:// или https://
	TLSVerify bool          // DOCKER_TLS_VERIFY
	CertPath  string        // DOCKER_CERT_PATH: ca.pem, cert.pem, key.pem
	Timeout   time.Duration // таймаут одного HTTP-запроса
}

// OptionsFromEnv собирает Options из окружения процесса.
func OptionsFromEnv() Options {
	return Options{
		Host:      os.Getenv("DOCKER_HOST"),
		TLSVerify: os.Getenv("DOCKER_TLS_VERIFY") != "",
		CertPath:  os.Getenv("DOCKER_CERT_PATH"),
	}
}

// DefaultHost возвращает адрес демона по умолчанию для текущей ОС.
func DefaultHost() string {
	if runtime.GOOS == "windows" {
		return defaultNamedPipe
	}
	return defaultUnixSocket
}

// Client — HTTP-клиент Docker Engine API.
type Client struct {
	hc      *http.Client
	baseURL string
	host    string
	tls     bool
	version string

	probesMu sync.Mutex
	probes   map[string]bool // ID временных контейнеров, созданных этим клиентом
}

// APIError — ошибка, которую вернул демон (HTTP-статус >= 400).
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("docker api: %d %s", e.StatusCode, e.Message)
}

// IsNotFound сообщает, что объект не найден (например, удалён во время сканирования).
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// New создаёт клиент по заданным параметрам подключения.
func New(opts Options) (*Client, error) {
	host := opts.Host
	if host == "" {
		host = DefaultHost()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	u, err := url.Parse(host)
	if err != nil {
		return nil, fmt.Errorf("разбор DOCKER_HOST %q: %w", host, err)
	}

	transport := &http.Transport{
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     30 * time.Second,
	}
	c := &Client{host: host}

	switch u.Scheme {
	case "unix":
		socket := u.Path
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}
		c.baseURL = "http://docker"
	case "npipe":
		pipe := strings.ReplaceAll(u.Path, "/", `\`)
		transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialPipe(ctx, pipe)
		}
		c.baseURL = "http://docker"
	case "tcp", "http", "https":
		useTLS := opts.TLSVerify || u.Scheme == "https"
		if useTLS {
			cfg, err := loadTLSConfig(opts.CertPath)
			if err != nil {
				return nil, err
			}
			transport.TLSClientConfig = cfg
			c.baseURL = "https://" + u.Host
			c.tls = true
		} else {
			c.baseURL = "http://" + u.Host
		}
	default:
		return nil, fmt.Errorf("неподдерживаемая схема DOCKER_HOST: %q", u.Scheme)
	}

	c.hc = &http.Client{Transport: transport, Timeout: timeout}
	return c, nil
}

// NewWithHTTPClient нужен тестам: позволяет направить клиент на httptest.Server.
func NewWithHTTPClient(baseURL string, hc *http.Client) *Client {
	return &Client{hc: hc, baseURL: strings.TrimRight(baseURL, "/"), host: baseURL}
}

func loadTLSConfig(certPath string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if certPath == "" {
		return cfg, nil
	}
	// os.Root ограничивает чтение каталогом сертификатов (защита от обхода пути).
	root, err := os.OpenRoot(certPath)
	if err != nil {
		return nil, fmt.Errorf("каталог сертификатов: %w", err)
	}
	defer root.Close()
	files := map[string][]byte{}
	for _, name := range []string{"ca.pem", "cert.pem", "key.pem"} {
		data, err := root.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("чтение %s: %w", name, err)
		}
		files[name] = data
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(files["ca.pem"]) {
		return nil, errors.New("ca.pem не содержит сертификатов")
	}
	cert, err := tls.X509KeyPair(files["cert.pem"], files["key.pem"])
	if err != nil {
		return nil, fmt.Errorf("загрузка клиентского сертификата: %w", err)
	}
	cfg.RootCAs = pool
	cfg.Certificates = []tls.Certificate{cert}
	return cfg, nil
}

// Host — адрес демона, к которому подключён клиент.
func (c *Client) Host() string { return c.host }

// TLS сообщает, защищено ли соединение с демоном TLS.
func (c *Client) TLS() bool { return c.tls }

// Transport возвращает тип транспорта: unix, npipe или tcp.
func (c *Client) Transport() string {
	switch {
	case strings.HasPrefix(c.host, "unix://"):
		return "unix"
	case strings.HasPrefix(c.host, "npipe://"):
		return "npipe"
	default:
		return "tcp"
	}
}

// APIVersion — согласованная версия API ("" до вызова Negotiate).
func (c *Client) APIVersion() string { return c.version }

// Negotiate выбирает версию API: минимум из версии демона и MaxAPIVersion.
func (c *Client) Negotiate(ctx context.Context) error {
	var v Version
	if err := c.do(ctx, http.MethodGet, "/version", nil, nil, &v, false); err != nil {
		return err
	}
	c.version = MaxAPIVersion
	if v.APIVersion != "" && CompareVersions(v.APIVersion, MaxAPIVersion) < 0 {
		c.version = v.APIVersion
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body any, out any, versioned bool) error {
	resp, err := c.request(ctx, method, path, query, body, versioned)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponseBytes)).Decode(out); err != nil {
		return fmt.Errorf("декодирование ответа %s %s: %w", method, path, err)
	}
	return nil
}

// request выполняет запрос и проверяет статус; тело ответа закрывает вызывающий.
func (c *Client) request(ctx context.Context, method, path string, query url.Values, body any, versioned bool) (*http.Response, error) {
	full := c.baseURL
	if versioned && c.version != "" {
		full += "/v" + c.version
	}
	full += path
	if len(query) > 0 {
		full += "?" + query.Encode()
	}

	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = strings.NewReader(string(raw))
	}
	req, err := http.NewRequestWithContext(ctx, method, full, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("запрос %s %s: %w", method, path, err)
	}
	if resp.StatusCode >= http.StatusBadRequest {
		defer resp.Body.Close()
		var payload struct {
			Message string `json:"message"`
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if json.Unmarshal(raw, &payload) != nil || payload.Message == "" {
			payload.Message = strings.TrimSpace(string(raw))
		}
		return nil, &APIError{StatusCode: resp.StatusCode, Message: payload.Message}
	}
	return resp, nil
}

// Ping проверяет доступность демона.
func (c *Client) Ping(ctx context.Context) error {
	return c.do(ctx, http.MethodGet, "/_ping", nil, nil, nil, false)
}

// Version возвращает сведения о версии демона.
func (c *Client) Version(ctx context.Context) (Version, error) {
	var v Version
	err := c.do(ctx, http.MethodGet, "/version", nil, nil, &v, true)
	return v, err
}

// Info возвращает общесистемные сведения (docker info).
func (c *Client) Info(ctx context.Context) (Info, error) {
	var v Info
	err := c.do(ctx, http.MethodGet, "/info", nil, nil, &v, true)
	return v, err
}

// ListContainers перечисляет контейнеры; all=true включает остановленные.
func (c *Client) ListContainers(ctx context.Context, all bool) ([]ContainerSummary, error) {
	q := url.Values{}
	if all {
		q.Set("all", "1")
	}
	var v []ContainerSummary
	err := c.do(ctx, http.MethodGet, "/containers/json", q, nil, &v, true)
	return v, err
}

// InspectContainer возвращает полную конфигурацию контейнера.
func (c *Client) InspectContainer(ctx context.Context, id string) (ContainerJSON, error) {
	var v ContainerJSON
	err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/json", nil, nil, &v, true)
	return v, err
}

// ContainerTop возвращает список процессов запущенного контейнера.
func (c *Client) ContainerTop(ctx context.Context, id string) (TopResult, error) {
	var v TopResult
	err := c.do(ctx, http.MethodGet, "/containers/"+url.PathEscape(id)+"/top", nil, nil, &v, true)
	return v, err
}

// ListImages перечисляет локальные образы.
func (c *Client) ListImages(ctx context.Context) ([]ImageSummary, error) {
	var v []ImageSummary
	err := c.do(ctx, http.MethodGet, "/images/json", nil, nil, &v, true)
	return v, err
}

// InspectImage возвращает конфигурацию образа.
func (c *Client) InspectImage(ctx context.Context, ref string) (ImageInspect, error) {
	var v ImageInspect
	err := c.do(ctx, http.MethodGet, "/images/"+url.PathEscape(ref)+"/json", nil, nil, &v, true)
	return v, err
}

// ImageHistory возвращает историю слоёв образа (инструкции Dockerfile).
func (c *Client) ImageHistory(ctx context.Context, ref string) ([]HistoryItem, error) {
	var v []HistoryItem
	err := c.do(ctx, http.MethodGet, "/images/"+url.PathEscape(ref)+"/history", nil, nil, &v, true)
	return v, err
}

// InspectNetwork возвращает параметры сети (нужен мост bridge для п. 2.2).
func (c *Client) InspectNetwork(ctx context.Context, name string) (Network, error) {
	var v Network
	err := c.do(ctx, http.MethodGet, "/networks/"+url.PathEscape(name), nil, nil, &v, true)
	return v, err
}

// CompareVersions сравнивает версии вида "1.43" или "27.3.1" покомпонентно.
func CompareVersions(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(leadingDigits(pa[i]))
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(leadingDigits(pb[i]))
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func leadingDigits(s string) string {
	for i, r := range s {
		if r < '0' || r > '9' {
			return s[:i]
		}
	}
	return s
}
