// Package rules содержит проверки CIS Docker Benchmark v1.6.0 и движок их
// вычисления по снимку collector.Snapshot.
package rules

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"dockcis/agent/internal/collector"
)

// Benchmark — версия стандарта, на нумерацию которого опираются правила.
const Benchmark = "CIS Docker Benchmark v1.6.0"

// WaiveLabel — метка контейнера или образа со списком исключённых правил,
// например org.dockcis.waive=5.32,5.13 для самого агента.
const WaiveLabel = "org.dockcis.waive"

// Status — результат проверки.
type Status string

// Возможные статусы проверки.
const (
	StatusPass   Status = "PASS"   // требование выполнено
	StatusFail   Status = "FAIL"   // нарушение
	StatusWarn   Status = "WARN"   // требует ручного анализа
	StatusInfo   Status = "INFO"   // справочная информация
	StatusNA     Status = "NA"     // неприменимо к объекту
	StatusWaived Status = "WAIVED" // нарушение принято как исключение
	StatusError  Status = "ERROR"  // проверку не удалось выполнить
)

// Severity — критичность нарушения.
type Severity string

// Уровни критичности.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank упорядочивает критичность: чем больше, тем опаснее.
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	}
	return 0
}

// Scope — тип объекта, к которому применяется правило.
type Scope string

// Области применения правил.
const (
	ScopeDaemon    Scope = "daemon"
	ScopeImage     Scope = "image"
	ScopeContainer Scope = "container"
)

// Outcome — результат одного вызова проверки.
type Outcome struct {
	Status   Status
	Evidence string
}

func pass(format string, args ...any) Outcome { return outcome(StatusPass, format, args...) }
func fail(format string, args ...any) Outcome { return outcome(StatusFail, format, args...) }
func warn(format string, args ...any) Outcome { return outcome(StatusWarn, format, args...) }
func info(format string, args ...any) Outcome { return outcome(StatusInfo, format, args...) }
func na(format string, args ...any) Outcome   { return outcome(StatusNA, format, args...) }

func outcome(s Status, format string, args ...any) Outcome {
	return Outcome{Status: s, Evidence: fmt.Sprintf(format, args...)}
}

// Config — параметры проверок, не зависящие от снимка.
type Config struct {
	Workers     int
	MaxImageAge time.Duration
	Now         time.Time
}

// DefaultConfig — значения по умолчанию.
func DefaultConfig() Config {
	return Config{Workers: 8, MaxImageAge: 180 * 24 * time.Hour, Now: time.Now().UTC()}
}

// Rule — описание правила и функция его проверки (ровно одна по Scope).
type Rule struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Section   string   `json:"section"`
	Severity  Severity `json:"severity"`
	Scope     Scope    `json:"scope"`
	Automated bool     `json:"automated"`

	daemon    func(*collector.Snapshot) Outcome
	image     func(*collector.Image, Config) Outcome
	container func(*collector.Container, *collector.Snapshot) Outcome
}

// Section-заголовки по структуре CIS Docker Benchmark.
const (
	SectionDaemon    = "2 Конфигурация демона Docker"
	SectionImages    = "4 Образы контейнеров и файлы сборки"
	SectionRuntime   = "5 Среда выполнения контейнеров"
	SectionExtension = "EXT Дополнительные проверки"
)

// Target — объект проверки.
type Target struct {
	Kind Scope  `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Finding — результат применения правила к объекту.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Title    string   `json:"title"`
	Section  string   `json:"section"`
	Severity Severity `json:"severity"`
	Status   Status   `json:"status"`
	Target   Target   `json:"target"`
	Evidence string   `json:"evidence"`
}

// CompareIDs упорядочивает идентификаторы "2.10" после "2.9", EXT-* в конце.
func CompareIDs(a, b string) int {
	ea, eb := strings.HasPrefix(a, "EXT-"), strings.HasPrefix(b, "EXT-")
	if ea != eb {
		if ea {
			return 1
		}
		return -1
	}
	a, b = strings.TrimPrefix(a, "EXT-"), strings.TrimPrefix(b, "EXT-")
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		x, errX := strconv.Atoi(pa[i])
		y, errY := strconv.Atoi(pb[i])
		if errX != nil || errY != nil {
			if c := strings.Compare(pa[i], pb[i]); c != 0 {
				return c
			}
			continue
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return len(pa) - len(pb)
}
