// Команда dockcis-agent — агент аудита Docker на соответствие CIS Docker Benchmark.
//
//	dockcis-agent scan   [флаги]   однократное сканирование, отчёт JSON или текст
//	dockcis-agent rules            список правил в JSON
//	dockcis-agent serve  [флаги]   HTTP-режим для анализатора
//	dockcis-agent version
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dockcis/agent/internal/buildinfo"
	"dockcis/agent/internal/dockerapi"
	"dockcis/agent/internal/report"
	"dockcis/agent/internal/rules"
	"dockcis/agent/internal/scan"
	"dockcis/agent/internal/server"
)

// Коды возврата: 0 — успех, 1 — ошибка выполнения, 2 — найдены нарушения
// не ниже порога --fail-on (для конвейеров CI).
const (
	exitOK         = 0
	exitError      = 1
	exitViolations = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return exitError
	}
	switch args[0] {
	case "scan":
		return cmdScan(args[1:], stdout, stderr)
	case "rules":
		return cmdRules(stdout)
	case "serve":
		return cmdServe(args[1:], stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "dockcis-agent", buildinfo.Version)
		return exitOK
	case "help", "-h", "--help":
		usage(stdout)
		return exitOK
	default:
		fmt.Fprintf(stderr, "неизвестная команда %q\n", args[0])
		usage(stderr)
		return exitError
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, `Использование: dockcis-agent <команда> [флаги]

Команды:
  scan      просканировать демон, образы и контейнеры
  rules     вывести список правил (JSON)
  serve     запустить HTTP-API для анализатора
  version   показать версию`)
}

// commonFlags — флаги подключения, общие для scan и serve.
type commonFlags struct {
	host        string
	workers     int
	maxImageAge time.Duration
}

func (c *commonFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&c.host, "host", "", "адрес демона (по умолчанию $DOCKER_HOST или сокет ОС)")
	fs.IntVar(&c.workers, "workers", 8, "число параллельных горутин сбора")
	fs.DurationVar(&c.maxImageAge, "max-image-age", 180*24*time.Hour, "возраст образа для п. 4.4")
}

func (c *commonFlags) runner() scan.Runner {
	opts := dockerapi.OptionsFromEnv()
	if c.host != "" {
		opts.Host = c.host
	}
	return scan.Runner{
		Docker:       opts,
		Workers:      c.workers,
		MaxImageAge:  c.maxImageAge,
		ContentTrust: os.Getenv("DOCKER_CONTENT_TRUST") == "1",
	}
}

type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	*l = append(*l, v)
	return nil
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		common     commonFlags
		format     = fs.String("format", "json", "формат вывода: json или text")
		output     = fs.String("output", "", "файл для отчёта (по умолчанию stdout)")
		noImages   = fs.Bool("no-images", false, "не проверять образы")
		noCtrs     = fs.Bool("no-containers", false, "не проверять контейнеры")
		deep       = fs.Bool("deep", false, "читать /etc/os-release из образов (временные контейнеры)")
		failOn     = fs.String("fail-on", "", "код 2, если есть FAIL не ниже: critical|high|medium|low")
		timeout    = fs.Duration("timeout", 5*time.Minute, "предельное время сканирования")
		images     listFlag
		containers listFlag
	)
	common.register(fs)
	fs.Var(&images, "image", "проверить только указанный образ (можно повторять)")
	fs.Var(&containers, "container", "проверить только указанный контейнер (можно повторять)")
	if err := fs.Parse(args); err != nil {
		return exitError
	}
	*failOn = strings.ToLower(*failOn)
	if *failOn != "" && rules.SeverityRank(rules.Severity(*failOn)) == 0 {
		fmt.Fprintf(stderr, "ошибка: --fail-on: ожидается critical, high, medium или low, получено %q\n", *failOn)
		return exitError
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	ctx, cancelTimeout := context.WithTimeout(ctx, *timeout)
	defer cancelTimeout()

	withImages, withContainers := !*noImages, !*noCtrs
	rep, err := common.runner().Run(ctx, scan.Request{
		Images:         &withImages,
		Containers:     &withContainers,
		Deep:           deep,
		ImageRefs:      images,
		ContainerNames: containers,
	})
	if err != nil {
		fmt.Fprintln(stderr, "ошибка:", err)
		return exitError
	}

	out := stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			fmt.Fprintln(stderr, "ошибка:", err)
			return exitError
		}
		defer f.Close()
		out = f
	}
	switch *format {
	case "json":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		err = enc.Encode(rep)
	case "text":
		err = report.WriteText(out, rep)
	default:
		err = fmt.Errorf("неизвестный формат %q", *format)
	}
	if err != nil {
		fmt.Fprintln(stderr, "ошибка:", err)
		return exitError
	}

	if *failOn != "" && report.HasFailuresAtLeast(rep.Findings, rules.Severity(*failOn)) {
		return exitViolations
	}
	return exitOK
}

func cmdRules(stdout io.Writer) int {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rules.All()); err != nil {
		return exitError
	}
	return exitOK
}

func cmdServe(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var common commonFlags
	listen := fs.String("listen", "127.0.0.1:8081", "адрес HTTP-сервера")
	common.register(fs)
	if err := fs.Parse(args); err != nil {
		return exitError
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	runner := common.runner()
	srv := server.New(runner.Run, os.Getenv("DOCKCIS_AGENT_TOKEN"), 5*time.Minute, logger)
	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      6 * time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	logger.Info("агент запущен", "listen", *listen, "version", buildinfo.Version)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("сервер остановлен с ошибкой", "err", err)
		return exitError
	}
	return exitOK
}
