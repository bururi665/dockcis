package rules

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"dockcis/agent/internal/collector"
)

var (
	// indexUpdateRe находит обновление индекса пакетов без установки.
	indexUpdateRe = regexp.MustCompile(`\b(apt-get|apt|apk|yum|dnf|microdnf|zypper)\s+(-\S+\s+)*(update|makecache|refresh)\b`)
	installRe     = regexp.MustCompile(`\b(install|add|upgrade)\b`)

	// addRe находит инструкцию ADD в истории (классический сборщик и BuildKit).
	addRe = regexp.MustCompile(`(^|#\(nop\)\s+)ADD\s+(\S+)`)
	// rootfsAddRe — распаковка корневой ФС базового образа ("ADD file:<hash> in /"
	// или "ADD alpine-minirootfs.tar.gz /"): её выполняет автор базового образа,
	// и ADD здесь оправдан распаковкой архива.
	rootfsAddRe = regexp.MustCompile(`^ADD\s+((file|multi):[0-9a-f]+|\S+\.tar(\.\w+)?)\s+(in\s+)?/\s*$`)

	// secretNameRe — имена переменных, в которых обычно передают секреты.
	secretNameRe = regexp.MustCompile(`(?i)(passw(or)?d|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)`)
	// secretAssignRe — присваивание секрета в инструкциях сборки (ARG, RUN с аргументами).
	secretAssignRe = regexp.MustCompile(`(?i)\b(\w*(passw(or)?d|secret|token|api[_-]?key|access[_-]?key)\w*)=([^\s"']+)`)

	adminPorts = map[string]string{
		"22/tcp":   "SSH",
		"23/tcp":   "Telnet",
		"2375/tcp": "Docker API без TLS",
		"2376/tcp": "Docker API",
		"3389/tcp": "RDP",
		"5900/tcp": "VNC",
	}
)

var imageRules = []Rule{
	{ID: "4.1", Title: "Для контейнера создан непривилегированный пользователь (USER)",
		Section: SectionImages, Severity: SeverityHigh, Scope: ScopeImage, Automated: true, image: checkImageUser},
	{ID: "4.4", Title: "Образ регулярно пересобирается с обновлениями безопасности",
		Section: SectionImages, Severity: SeverityLow, Scope: ScopeImage, Automated: false, image: checkImageAge},
	{ID: "4.6", Title: "В образ добавлена инструкция HEALTHCHECK",
		Section: SectionImages, Severity: SeverityMedium, Scope: ScopeImage, Automated: true, image: checkImageHealthcheck},
	{ID: "4.7", Title: "Обновление индекса пакетов не выполняется отдельной инструкцией",
		Section: SectionImages, Severity: SeverityLow, Scope: ScopeImage, Automated: false, image: checkUpdateAlone},
	{ID: "4.9", Title: "Вместо ADD используется COPY",
		Section: SectionImages, Severity: SeverityLow, Scope: ScopeImage, Automated: false, image: checkAddInstruction},
	{ID: "4.10", Title: "Секреты не хранятся в образе (ENV, ARG, инструкции сборки)",
		Section: SectionImages, Severity: SeverityHigh, Scope: ScopeImage, Automated: false, image: checkImageSecrets},
	{ID: "EXT-3", Title: "Образ не используется по плавающему тегу latest",
		Section: SectionExtension, Severity: SeverityLow, Scope: ScopeImage, Automated: true, image: checkLatestTag},
	{ID: "EXT-4", Title: "Образ не открывает порты удалённого администрирования",
		Section: SectionExtension, Severity: SeverityMedium, Scope: ScopeImage, Automated: true, image: checkAdminPorts},
}

// IsRootUser сообщает, что USER не задан или указывает на root.
func IsRootUser(u string) bool {
	u = strings.TrimSpace(u)
	if u == "" || u == "root" || u == "0" {
		return true
	}
	return strings.HasPrefix(u, "root:") || strings.HasPrefix(u, "0:")
}

func checkImageUser(img *collector.Image, _ Config) Outcome {
	user := ""
	if img.Inspect.Config != nil {
		user = img.Inspect.Config.User
	}
	if IsRootUser(user) {
		if user == "" {
			user = "не задан"
		}
		return fail("процесс контейнера будет запущен от root (USER %s)", user)
	}
	return pass("USER %s", user)
}

func checkImageAge(img *collector.Image, cfg Config) Outcome {
	created, err := time.Parse(time.RFC3339Nano, img.Inspect.Created)
	if err != nil {
		return na("дата создания образа неизвестна")
	}
	age := cfg.Now.Sub(created)
	days := int(age.Hours() / 24)
	if age > cfg.MaxImageAge {
		return warn("образ собран %d дн. назад (порог %d дн.): возможно, не содержит исправлений безопасности",
			days, int(cfg.MaxImageAge.Hours()/24))
	}
	return pass("образ собран %d дн. назад", days)
}

func checkImageHealthcheck(img *collector.Image, _ Config) Outcome {
	cfg := img.Inspect.Config
	if cfg == nil || cfg.Healthcheck == nil || len(cfg.Healthcheck.Test) == 0 {
		return fail("инструкция HEALTHCHECK отсутствует")
	}
	if cfg.Healthcheck.Test[0] == "NONE" {
		return fail("HEALTHCHECK явно отключён (NONE)")
	}
	return pass("HEALTHCHECK: %s", truncate(strings.Join(cfg.Healthcheck.Test, " "), 80))
}

func checkUpdateAlone(img *collector.Image, _ Config) Outcome {
	if img.HistoryErr != "" {
		return historyUnavailable(img)
	}
	for _, h := range img.History {
		cmd := h.CreatedBy
		if indexUpdateRe.MatchString(cmd) && !installRe.MatchString(stripUpdate(cmd)) {
			return fail("обновление индекса без установки пакетов: %s", truncate(cleanCreatedBy(cmd), 100))
		}
	}
	return pass("отдельных команд update не найдено")
}

// stripUpdate удаляет сами команды update, чтобы слово "update" не
// засчитывалось как установка.
func stripUpdate(cmd string) string {
	return indexUpdateRe.ReplaceAllString(cmd, "")
}

func historyUnavailable(img *collector.Image) Outcome {
	return Outcome{Status: StatusError, Evidence: "история сборки не получена: " + img.HistoryErr}
}

func checkAddInstruction(img *collector.Image, _ Config) Outcome {
	if img.HistoryErr != "" {
		return historyUnavailable(img)
	}
	var remote, local []string
	for _, h := range img.History {
		cmd := cleanCreatedBy(h.CreatedBy)
		m := addRe.FindStringSubmatch(cmd)
		if m == nil || rootfsAddRe.MatchString(cmd) {
			continue
		}
		if strings.HasPrefix(m[2], "http://") || strings.HasPrefix(m[2], "https://") {
			remote = append(remote, truncate(cmd, 90))
		} else {
			local = append(local, truncate(cmd, 90))
		}
	}
	switch {
	case len(remote) > 0:
		return fail("ADD загружает файлы по сети без проверки целостности: %s", strings.Join(remote, "; "))
	case len(local) > 0:
		return warn("используется ADD (замените на COPY, если не нужна распаковка архива): %s", strings.Join(local, "; "))
	}
	return pass("инструкции ADD не используются")
}

func checkImageSecrets(img *collector.Image, _ Config) Outcome {
	var found []string
	current := map[string]bool{} // NAME=value из итоговой конфигурации
	if img.Inspect.Config != nil {
		for _, kv := range img.Inspect.Config.Env {
			name, value, _ := strings.Cut(kv, "=")
			if value == "" || strings.HasSuffix(strings.ToUpper(name), "_FILE") {
				continue
			}
			if secretNameRe.MatchString(name) {
				current[name+"="+value] = true
				found = append(found, "ENV "+name+"="+MaskSecret(value))
			}
		}
	}
	// История хранит и затёртые позже значения (ENV TOKEN=x, затем ENV TOKEN=),
	// и аргументы сборки, поэтому строки ENV не пропускаются.
	for _, h := range img.History {
		for _, m := range secretAssignRe.FindAllStringSubmatch(h.CreatedBy, -1) {
			if current[m[1]+"="+m[4]] || strings.HasSuffix(strings.ToUpper(m[1]), "_FILE") {
				continue
			}
			found = append(found, "история: "+m[1]+"="+MaskSecret(m[4]))
		}
	}
	if len(found) == 0 && img.HistoryErr != "" {
		return historyUnavailable(img)
	}
	if len(found) == 0 {
		return pass("признаков секретов в ENV и истории сборки нет")
	}
	slices.Sort(found)
	found = slices.Compact(found)
	return fail("в образе сохранены вероятные секреты: %s", strings.Join(found, ", "))
}

func checkLatestTag(img *collector.Image, _ Config) Outcome {
	tags := img.Inspect.RepoTags
	if len(tags) == 0 || (len(tags) == 1 && tags[0] == "<none>:<none>") {
		return warn("образ без тега (dangling): невозможно определить версию")
	}
	for _, t := range tags {
		if strings.HasSuffix(t, ":latest") {
			return warn("используется плавающий тег %s: версия меняется при каждой загрузке", t)
		}
	}
	return pass("теги: %s", strings.Join(tags, ", "))
}

func checkAdminPorts(img *collector.Image, _ Config) Outcome {
	if img.Inspect.Config == nil {
		return pass("порты не объявлены")
	}
	var found []string
	for port := range img.Inspect.Config.ExposedPorts {
		if name, ok := adminPorts[port]; ok {
			found = append(found, fmt.Sprintf("%s (%s)", port, name))
		}
	}
	if len(found) == 0 {
		return pass("портов удалённого администрирования нет")
	}
	slices.Sort(found)
	return fail("EXPOSE портов удалённого администрирования: %s", strings.Join(found, ", "))
}

// urlCredRe — учётные данные в URL (https://user:token@host).
var urlCredRe = regexp.MustCompile(`(://)[^/\s:@]+(:[^/\s@]*)?@`)

// Redact маскирует значения секретов (KEY=value для имён с password, token, …)
// и учётные данные в URL. Повторное применение результат не меняет.
func Redact(s string) string {
	s = urlCredRe.ReplaceAllString(s, "${1}***@")
	return secretAssignRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := secretAssignRe.FindStringSubmatch(m)
		return sub[1] + "=" + MaskSecret(sub[4])
	})
}

// MaskSecret оставляет два первых символа значения, остальное скрывает.
func MaskSecret(v string) string {
	if len(v) <= 2 {
		return "***"
	}
	return v[:2] + "***"
}

// cleanCreatedBy убирает служебные префиксы классического сборщика и BuildKit.
func cleanCreatedBy(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "/bin/sh -c ")
	s = strings.TrimPrefix(s, "#(nop) ")
	s = strings.TrimSuffix(s, " # buildkit")
	return strings.TrimSpace(s)
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
