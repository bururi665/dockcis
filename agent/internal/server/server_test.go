package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"dockcis/agent/internal/report"
	"dockcis/agent/internal/scan"
)

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func okScan(_ context.Context, req scan.Request) (report.Report, error) {
	r := report.Report{Schema: report.Schema}
	if req.Deep != nil && *req.Deep {
		r.Errors = []string{"deep"}
	}
	return r, nil
}

func TestHealthAndRules(t *testing.T) {
	h := New(okScan, "", 0, quietLogger()).Handler()
	for _, path := range []string{"/healthz", "/v1/rules"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d", path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/rules", nil))
	var rules []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rules); err != nil || len(rules) < 45 {
		t.Fatalf("список правил: %v, %d", err, len(rules))
	}
}

func TestScanRequiresToken(t *testing.T) {
	h := New(okScan, "s3cret", 0, quietLogger()).Handler()
	cases := []struct {
		auth string
		want int
	}{
		{"", http.StatusUnauthorized},
		{"Bearer wrong", http.StatusUnauthorized},
		{"Bearer s3cret", http.StatusOK},
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodPost, "/v1/scan", strings.NewReader(`{"deep":true}`))
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("Authorization=%q: %d, ожидалось %d", tc.auth, rec.Code, tc.want)
		}
	}
}

func TestScanPassesRequestAndHandlesErrors(t *testing.T) {
	h := New(okScan, "", 0, quietLogger()).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/scan", strings.NewReader(`{"deep":true}`)))
	var rep report.Report
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil || len(rep.Errors) != 1 {
		t.Fatalf("параметры запроса не переданы сканеру: %v %+v", err, rep)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/scan", strings.NewReader(`{bad json`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("некорректный JSON: %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/scan", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("пустое тело допустимо (значения по умолчанию): %d", rec.Code)
	}

	failing := New(func(context.Context, scan.Request) (report.Report, error) {
		return report.Report{}, errors.New("демон недоступен")
	}, "", 0, quietLogger()).Handler()
	rec = httptest.NewRecorder()
	failing.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/scan", nil))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "демон недоступен") {
		t.Fatalf("ошибка сканера: %d %s", rec.Code, rec.Body.String())
	}
}

func TestOnlyOneScanAtATime(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	slow := func(context.Context, scan.Request) (report.Report, error) {
		close(started)
		<-release
		return report.Report{}, nil
	}
	h := New(slow, "", time.Minute, quietLogger()).Handler()

	done := make(chan int)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/scan", nil))
		done <- rec.Code
	}()
	<-started

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/scan", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("параллельный скан: %d, ожидалось 429", rec.Code)
	}
	close(release)
	if code := <-done; code != http.StatusOK {
		t.Fatalf("первый скан: %d", code)
	}
}

func TestMethodNotAllowed(t *testing.T) {
	h := New(okScan, "", 0, quietLogger()).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/scan", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /v1/scan: %d", rec.Code)
	}
}
