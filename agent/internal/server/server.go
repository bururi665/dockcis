// Package server реализует HTTP-режим агента (dockcis-agent serve), через
// который Python-анализатор запускает сканирование в контейнерной среде.
package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"dockcis/agent/internal/buildinfo"
	"dockcis/agent/internal/report"
	"dockcis/agent/internal/rules"
	"dockcis/agent/internal/scan"
)

const maxRequestBody = 1 << 20

// ScanFunc выполняет сканирование; в тестах подменяется заглушкой.
type ScanFunc func(ctx context.Context, req scan.Request) (report.Report, error)

// Server — HTTP-обработчики агента.
type Server struct {
	scan    ScanFunc
	token   string
	timeout time.Duration
	busy    chan struct{} // семафор: агент выполняет не более одного скана
	log     *slog.Logger
}

// New создаёт сервер. Пустой token отключает аутентификацию (только для
// изолированной сети docker compose).
func New(fn ScanFunc, token string, timeout time.Duration, log *slog.Logger) *Server {
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	return &Server{scan: fn, token: token, timeout: timeout, busy: make(chan struct{}, 1), log: log}
}

// Handler возвращает маршрутизатор с журналированием запросов.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /v1/rules", s.handleRules)
	mux.HandleFunc("POST /v1/scan", s.requireToken(s.handleScan))
	return s.logRequests(mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": buildinfo.Version})
}

func (s *Server) handleRules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, rules.All())
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var req scan.Request
	body := http.MaxBytesReader(w, r.Body, maxRequestBody)
	if err := json.NewDecoder(body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "некорректное тело запроса: "+err.Error())
		return
	}

	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		writeError(w, http.StatusTooManyRequests, "сканирование уже выполняется")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.timeout)
	defer cancel()
	rep, err := s.scan(ctx, req)
	if err != nil {
		s.log.Error("сканирование завершилось ошибкой", "err", err)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) requireToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.token != "" {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
				writeError(w, http.StatusUnauthorized, "требуется токен агента")
				return
			}
		}
		next(w, r)
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.log.Info("http", "method", r.Method, "path", r.URL.Path, "status", rec.status,
			"ms", time.Since(start).Milliseconds())
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
