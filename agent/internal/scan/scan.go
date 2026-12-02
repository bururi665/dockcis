// Package scan связывает подключение к демону, сбор фактов, проверку правил
// и построение отчёта в одну операцию, общую для CLI и HTTP-режима.
package scan

import (
	"context"
	"fmt"
	"time"

	"dockcis/agent/internal/collector"
	"dockcis/agent/internal/dockerapi"
	"dockcis/agent/internal/report"
	"dockcis/agent/internal/rules"
)

// Request — параметры одного сканирования (тело POST /v1/scan).
type Request struct {
	Images         *bool    `json:"images,omitempty"`
	Containers     *bool    `json:"containers,omitempty"`
	Deep           *bool    `json:"deep,omitempty"`
	ImageRefs      []string `json:"image_refs,omitempty"`
	ContainerNames []string `json:"container_names,omitempty"`
}

// Runner хранит настройки, общие для всех сканирований процесса.
type Runner struct {
	Docker       dockerapi.Options
	Workers      int
	MaxImageAge  time.Duration
	ContentTrust bool
}

// Run выполняет сканирование и возвращает отчёт.
func (r Runner) Run(ctx context.Context, req Request) (report.Report, error) {
	started := time.Now()
	client, err := dockerapi.New(r.Docker)
	if err != nil {
		return report.Report{}, err
	}
	if err := client.Negotiate(ctx); err != nil {
		return report.Report{}, fmt.Errorf("демон Docker недоступен (%s): %w", client.Host(), err)
	}

	snap := collector.Collect(ctx, client, collector.Options{
		Images:         boolOr(req.Images, true),
		Containers:     boolOr(req.Containers, true),
		Deep:           boolOr(req.Deep, false),
		Workers:        r.Workers,
		ImageRefs:      req.ImageRefs,
		ContainerNames: req.ContainerNames,
		Endpoint: collector.Endpoint{
			Host:       client.Host(),
			Transport:  client.Transport(),
			TLS:        client.TLS(),
			APIVersion: client.APIVersion(),
		},
		Env: collector.ClientEnv{ContentTrust: r.ContentTrust},
	})

	cfg := rules.DefaultConfig()
	if r.Workers > 0 {
		cfg.Workers = r.Workers
	}
	if r.MaxImageAge > 0 {
		cfg.MaxImageAge = r.MaxImageAge
	}
	findings := rules.Evaluate(snap, cfg)
	return report.Build(snap, findings, started, time.Now()), nil
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}
