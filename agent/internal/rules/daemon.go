package rules

import (
	"slices"
	"strings"

	"dockcis/agent/internal/collector"
)

// loopbackCIDRs демон считает небезопасными по умолчанию — это не нарушение.
var loopbackCIDRs = []string{"127.0.0.0/8", "::1/128"}

// localLoggingDrivers хранят журналы только на хосте.
var localLoggingDrivers = []string{"", "json-file", "local", "none"}

var daemonRules = []Rule{
	{ID: "2.1", Title: "Демон Docker запущен от непривилегированного пользователя (rootless)",
		Section: SectionDaemon, Severity: SeverityLow, Scope: ScopeDaemon, Automated: false, daemon: checkRootless},
	{ID: "2.2", Title: "Сетевой трафик между контейнерами в сети bridge по умолчанию ограничен",
		Section: SectionDaemon, Severity: SeverityMedium, Scope: ScopeDaemon, Automated: true, daemon: checkICC},
	{ID: "2.3", Title: "Уровень журналирования демона не ниже info (отладка выключена)",
		Section: SectionDaemon, Severity: SeverityLow, Scope: ScopeDaemon, Automated: true, daemon: checkDebug},
	{ID: "2.5", Title: "Небезопасные реестры не используются",
		Section: SectionDaemon, Severity: SeverityHigh, Scope: ScopeDaemon, Automated: true, daemon: checkInsecureRegistries},
	{ID: "2.6", Title: "Драйвер хранилища aufs не используется",
		Section: SectionDaemon, Severity: SeverityMedium, Scope: ScopeDaemon, Automated: true, daemon: checkAufs},
	{ID: "2.7", Title: "Удалённый доступ к демону защищён TLS-аутентификацией",
		Section: SectionDaemon, Severity: SeverityCritical, Scope: ScopeDaemon, Automated: true, daemon: checkTLS},
	{ID: "2.9", Title: "Включена изоляция пространств имён пользователей (userns-remap)",
		Section: SectionDaemon, Severity: SeverityMedium, Scope: ScopeDaemon, Automated: true, daemon: checkUserns},
	{ID: "2.12", Title: "Включена авторизация команд клиента Docker",
		Section: SectionDaemon, Severity: SeverityLow, Scope: ScopeDaemon, Automated: true, daemon: checkAuthz},
	{ID: "2.13", Title: "Настроено централизованное (удалённое) журналирование",
		Section: SectionDaemon, Severity: SeverityLow, Scope: ScopeDaemon, Automated: true, daemon: checkLogging},
	{ID: "2.15", Title: "Включён режим live restore",
		Section: SectionDaemon, Severity: SeverityLow, Scope: ScopeDaemon, Automated: true, daemon: checkLiveRestore},
	{ID: "2.18", Title: "Экспериментальные функции не используются в эксплуатации",
		Section: SectionDaemon, Severity: SeverityMedium, Scope: ScopeDaemon, Automated: true, daemon: checkExperimental},
	{ID: "4.5", Title: "Включён механизм доверия к содержимому (Docker Content Trust)",
		Section: SectionImages, Severity: SeverityLow, Scope: ScopeDaemon, Automated: true, daemon: checkContentTrust},
	{ID: "5.1", Title: "Режим Swarm не включён без необходимости",
		Section: SectionRuntime, Severity: SeverityLow, Scope: ScopeDaemon, Automated: true, daemon: checkSwarm},
}

func checkRootless(s *collector.Snapshot) Outcome {
	if s.Daemon.HasSecurityOption("rootless") {
		return pass("демон работает в режиме rootless")
	}
	return warn("демон запущен от root; оцените возможность режима rootless")
}

func checkICC(s *collector.Snapshot) Outcome {
	if s.Daemon.BridgeErr {
		return Outcome{Status: StatusError, Evidence: "параметры сети bridge не получены"}
	}
	if s.Daemon.Bridge == nil {
		return na("сеть bridge по умолчанию отсутствует")
	}
	v := s.Daemon.Bridge.Options["com.docker.network.bridge.enable_icc"]
	if v == "false" {
		return pass("enable_icc=false")
	}
	if v == "" {
		v = "true (по умолчанию)"
	}
	return fail("контейнеры в сети bridge свободно обмениваются трафиком: enable_icc=%s", v)
}

func checkDebug(s *collector.Snapshot) Outcome {
	if s.Daemon.Info.Debug {
		return fail("демон запущен в режиме отладки (debug)")
	}
	return pass("режим отладки выключен")
}

func checkInsecureRegistries(s *collector.Snapshot) Outcome {
	rc := s.Daemon.Info.RegistryConfig
	if rc == nil {
		return pass("настройки реестров не заданы")
	}
	var insecure []string
	for _, cidr := range rc.InsecureRegistryCIDRs {
		if !slices.Contains(loopbackCIDRs, cidr) {
			insecure = append(insecure, cidr)
		}
	}
	for name, idx := range rc.IndexConfigs {
		if !idx.Secure {
			insecure = append(insecure, name)
		}
	}
	if len(insecure) == 0 {
		return pass("небезопасные реестры не настроены")
	}
	slices.Sort(insecure)
	return fail("разрешены реестры без проверки TLS: %s", strings.Join(insecure, ", "))
}

func checkAufs(s *collector.Snapshot) Outcome {
	if s.Daemon.Info.Driver == "aufs" {
		return fail("используется устаревший драйвер aufs")
	}
	return pass("драйвер хранилища: %s", s.Daemon.Info.Driver)
}

func checkTLS(s *collector.Snapshot) Outcome {
	switch s.Endpoint.Transport {
	case "tcp":
		if s.Endpoint.TLS {
			return pass("подключение к %s защищено TLS", s.Endpoint.Host)
		}
		return fail("демон принимает команды по TCP без TLS: %s", s.Endpoint.Host)
	default:
		return info("подключение через локальный сокет (%s); убедитесь, что демон не слушает TCP без --tlsverify", s.Endpoint.Transport)
	}
}

func checkUserns(s *collector.Snapshot) Outcome {
	if s.Daemon.HasSecurityOption("userns") {
		return pass("userns-remap включён")
	}
	return fail("root в контейнере соответствует root на хосте (userns-remap выключен)")
}

func checkAuthz(s *collector.Snapshot) Outcome {
	if p := s.Daemon.Info.Plugins.Authorization; len(p) > 0 {
		return pass("плагины авторизации: %s", strings.Join(p, ", "))
	}
	return warn("плагины авторизации не подключены: любой клиент с доступом к сокету имеет полные права")
}

func checkLogging(s *collector.Snapshot) Outcome {
	d := s.Daemon.Info.LoggingDriver
	if slices.Contains(localLoggingDrivers, d) {
		return warn("журналы контейнеров хранятся локально (драйвер %q)", d)
	}
	return pass("драйвер журналирования: %s", d)
}

func checkLiveRestore(s *collector.Snapshot) Outcome {
	if s.Daemon.Info.LiveRestoreEnabled {
		return pass("live-restore включён")
	}
	if s.Daemon.Info.Swarm.LocalNodeState == "active" {
		return na("live-restore несовместим с режимом Swarm")
	}
	return fail("live-restore выключен: перезапуск демона остановит контейнеры")
}

func checkExperimental(s *collector.Snapshot) Outcome {
	if s.Daemon.Info.ExperimentalBuild || s.Daemon.Version.Experimental {
		return fail("включены экспериментальные функции демона")
	}
	return pass("экспериментальные функции выключены")
}

func checkContentTrust(s *collector.Snapshot) Outcome {
	if s.Env.ContentTrust {
		return pass("DOCKER_CONTENT_TRUST=1 в окружении агента")
	}
	return warn("DOCKER_CONTENT_TRUST не включён: подпись загружаемых образов не проверяется")
}

func checkSwarm(s *collector.Snapshot) Outcome {
	if s.Daemon.Info.Swarm.LocalNodeState == "active" {
		return warn("узел входит в Swarm; отключите режим, если оркестрация не используется")
	}
	return pass("режим Swarm не активен")
}
