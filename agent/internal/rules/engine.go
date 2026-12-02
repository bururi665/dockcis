package rules

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"dockcis/agent/internal/collector"
)

// All возвращает все правила, упорядоченные по идентификатору.
func All() []Rule {
	all := make([]Rule, 0, len(daemonRules)+len(imageRules)+len(containerRules))
	all = append(all, daemonRules...)
	all = append(all, imageRules...)
	all = append(all, containerRules...)
	slices.SortStableFunc(all, func(a, b Rule) int { return CompareIDs(a.ID, b.ID) })
	return all
}

// Evaluate применяет все правила к снимку. Образы и контейнеры проверяются
// параллельно, итоговый список детерминированно отсортирован.
func Evaluate(snap *collector.Snapshot, cfg Config) []Finding {
	if cfg.Workers <= 0 {
		cfg.Workers = 1
	}
	var findings []Finding

	daemonTarget := Target{Kind: ScopeDaemon, ID: snap.Daemon.Info.ID, Name: daemonName(snap)}
	for _, r := range daemonRules {
		out := safeCall(func() Outcome { return r.daemon(snap) })
		// без ответа /info правила считались бы по пустым данным и давали PASS
		if !snap.Daemon.InfoOK && !infoIndependent[r.ID] {
			out = Outcome{Status: StatusError, Evidence: "сведения о демоне (/info) не получены, см. ошибки сбора"}
		}
		findings = append(findings, newFinding(r, daemonTarget, out))
	}

	imgFindings, _ := collector.ParallelMap(context.Background(), snap.Images, cfg.Workers,
		func(_ context.Context, img collector.Image) ([]Finding, error) {
			t := Target{Kind: ScopeImage, ID: img.Inspect.ID, Name: img.Name()}
			out := make([]Finding, 0, len(imageRules))
			for _, r := range imageRules {
				o := safeCall(func() Outcome { return r.image(&img, cfg) })
				// исключения для образа не принимаются: метку ставит автор образа
				out = append(out, newFinding(r, t, o))
			}
			return out, nil
		})
	for _, fs := range imgFindings {
		findings = append(findings, fs...)
	}

	ctrFindings, _ := collector.ParallelMap(context.Background(), snap.Containers, cfg.Workers,
		func(_ context.Context, c collector.Container) ([]Finding, error) {
			t := Target{Kind: ScopeContainer, ID: c.Inspect.ID, Name: c.Name()}
			waived := containerWaivers(&c)
			out := make([]Finding, 0, len(containerRules))
			for _, r := range containerRules {
				o := safeCall(func() Outcome { return r.container(&c, snap) })
				out = append(out, applyWaiver(newFinding(r, t, o), waived))
			}
			return out, nil
		})
	for _, fs := range ctrFindings {
		findings = append(findings, fs...)
	}

	slices.SortStableFunc(findings, compareFindings)
	return findings
}

func newFinding(r Rule, t Target, o Outcome) Finding {
	return Finding{
		RuleID:   r.ID,
		Title:    r.Title,
		Section:  r.Section,
		Severity: r.Severity,
		Status:   o.Status,
		Target:   t,
		// обоснование может содержать строки истории сборки и URL — маскируем секреты
		// в одном месте, чтобы ни одно правило не вывело их в отчёт
		Evidence: Redact(o.Evidence),
	}
}

// infoIndependent — правила демона, не зависящие от ответа /info.
var infoIndependent = map[string]bool{"2.7": true, "4.5": true}

// containerWaivers принимает исключения только из метки, заданной на самом
// контейнере: метка, унаследованная от образа, — решение автора образа, а не
// администратора, и позволила бы скрыть нарушения любого контейнера.
func containerWaivers(c *collector.Container) map[string]bool {
	own := c.Labels()[WaiveLabel]
	if own == "" || own == c.ImageLabels[WaiveLabel] {
		return nil
	}
	return waivedRules(map[string]string{WaiveLabel: own})
}

// safeCall превращает панику в проверке в статус ERROR: одно ошибочное
// правило не должно обрушивать весь аудит.
func safeCall(fn func() Outcome) (out Outcome) {
	defer func() {
		if r := recover(); r != nil {
			out = Outcome{Status: StatusError, Evidence: fmt.Sprintf("внутренняя ошибка проверки: %v", r)}
		}
	}()
	return fn()
}

func waivedRules(labels map[string]string) map[string]bool {
	raw := labels[WaiveLabel]
	if raw == "" {
		return nil
	}
	out := map[string]bool{}
	for _, id := range strings.Split(raw, ",") {
		if id = strings.TrimSpace(id); id != "" {
			out[id] = true
		}
	}
	return out
}

func applyWaiver(f Finding, waived map[string]bool) Finding {
	if waived[f.RuleID] && (f.Status == StatusFail || f.Status == StatusWarn) {
		f.Evidence = fmt.Sprintf("исключение по метке %s; исходный результат %s: %s", WaiveLabel, f.Status, f.Evidence)
		f.Status = StatusWaived
	}
	return f
}

var kindOrder = map[Scope]int{ScopeDaemon: 0, ScopeImage: 1, ScopeContainer: 2}

func compareFindings(a, b Finding) int {
	if d := kindOrder[a.Target.Kind] - kindOrder[b.Target.Kind]; d != 0 {
		return d
	}
	if c := strings.Compare(a.Target.Name, b.Target.Name); c != 0 {
		return c
	}
	if c := strings.Compare(a.Target.ID, b.Target.ID); c != 0 {
		return c
	}
	return CompareIDs(a.RuleID, b.RuleID)
}

func daemonName(snap *collector.Snapshot) string {
	if snap.Daemon.Info.Name != "" {
		return snap.Daemon.Info.Name
	}
	return "docker-daemon"
}
