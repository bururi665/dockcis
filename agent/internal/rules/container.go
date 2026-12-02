package rules

import (
	"fmt"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"dockcis/agent/internal/collector"
	"dockcis/agent/internal/dockerapi"
)

// sensitiveHostDirs — каталоги хоста, монтирование которых даёт контроль над ним (п. 5.6).
var sensitiveHostDirs = []string{"/", "/boot", "/dev", "/etc", "/lib", "/proc", "/sys", "/usr"}

// dangerousCaps позволяют выйти за пределы контейнера или управлять хостом.
var dangerousCaps = []string{"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "SYS_RAWIO", "NET_ADMIN", "DAC_READ_SEARCH", "SYS_BOOT"}

var sshdRe = regexp.MustCompile(`(^|/)sshd(\s|$|:)`)

var containerRules = []Rule{
	{ID: "4.1", Title: "Процесс контейнера запущен от непривилегированного пользователя",
		Section: SectionImages, Severity: SeverityHigh, Scope: ScopeContainer, Automated: true, container: checkContainerUser},
	{ID: "5.2", Title: "Для контейнера включён профиль AppArmor",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkAppArmor},
	{ID: "5.3", Title: "Для контейнера заданы параметры SELinux",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkSELinux},
	{ID: "5.4", Title: "Привилегии ядра Linux (capabilities) ограничены",
		Section: SectionRuntime, Severity: SeverityHigh, Scope: ScopeContainer, Automated: true, container: checkCapabilities},
	{ID: "5.5", Title: "Привилегированный режим (--privileged) не используется",
		Section: SectionRuntime, Severity: SeverityCritical, Scope: ScopeContainer, Automated: true, container: checkPrivileged},
	{ID: "5.6", Title: "Чувствительные каталоги хоста не смонтированы в контейнер",
		Section: SectionRuntime, Severity: SeverityCritical, Scope: ScopeContainer, Automated: true, container: checkSensitiveMounts},
	{ID: "5.7", Title: "В контейнере не запущен сервер SSH",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkSSHD},
	{ID: "5.8", Title: "Привилегированные порты хоста (<1024) не публикуются",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkPrivilegedPorts},
	{ID: "5.9", Title: "Открыты только необходимые порты",
		Section: SectionRuntime, Severity: SeverityLow, Scope: ScopeContainer, Automated: false, container: checkOpenPorts},
	{ID: "5.10", Title: "Сетевое пространство имён хоста не используется совместно",
		Section: SectionRuntime, Severity: SeverityHigh, Scope: ScopeContainer, Automated: true, container: checkHostNetwork},
	{ID: "5.11", Title: "Объём памяти контейнера ограничен",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkMemoryLimit},
	{ID: "5.12", Title: "Задан приоритет (квота) процессорного времени",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkCPULimit},
	{ID: "5.13", Title: "Корневая файловая система смонтирована только для чтения",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkReadonlyRootfs},
	{ID: "5.14", Title: "Входящий трафик привязан к конкретному интерфейсу хоста",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkBindInterface},
	{ID: "5.15", Title: "Политика перезапуска on-failure ограничена 5 попытками",
		Section: SectionRuntime, Severity: SeverityLow, Scope: ScopeContainer, Automated: true, container: checkRestartPolicy},
	{ID: "5.16", Title: "Пространство имён процессов хоста не используется совместно",
		Section: SectionRuntime, Severity: SeverityHigh, Scope: ScopeContainer, Automated: true, container: checkHostPID},
	{ID: "5.17", Title: "Пространство имён IPC хоста не используется совместно",
		Section: SectionRuntime, Severity: SeverityHigh, Scope: ScopeContainer, Automated: true, container: checkHostIPC},
	{ID: "5.18", Title: "Устройства хоста не пробрасываются в контейнер напрямую",
		Section: SectionRuntime, Severity: SeverityHigh, Scope: ScopeContainer, Automated: false, container: checkDevices},
	{ID: "5.19", Title: "Ограничения ulimit переопределены при необходимости",
		Section: SectionRuntime, Severity: SeverityLow, Scope: ScopeContainer, Automated: false, container: checkUlimits},
	{ID: "5.20", Title: "Режим распространения монтирования не равен shared",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkMountPropagation},
	{ID: "5.21", Title: "Пространство имён UTS хоста не используется совместно",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkHostUTS},
	{ID: "5.22", Title: "Профиль seccomp по умолчанию не отключён",
		Section: SectionRuntime, Severity: SeverityHigh, Scope: ScopeContainer, Automated: true, container: checkSeccomp},
	{ID: "5.25", Title: "Использование cgroup подтверждено",
		Section: SectionRuntime, Severity: SeverityLow, Scope: ScopeContainer, Automated: true, container: checkCgroupParent},
	{ID: "5.26", Title: "Контейнеру запрещено получать дополнительные привилегии",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkNoNewPrivileges},
	{ID: "5.27", Title: "Состояние контейнера проверяется во время работы (health)",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkRuntimeHealth},
	{ID: "5.29", Title: "Задан лимит числа процессов (PIDs cgroup)",
		Section: SectionRuntime, Severity: SeverityMedium, Scope: ScopeContainer, Automated: true, container: checkPidsLimit},
	{ID: "5.30", Title: "Сеть docker0 (bridge по умолчанию) не используется",
		Section: SectionRuntime, Severity: SeverityLow, Scope: ScopeContainer, Automated: false, container: checkDefaultBridge},
	{ID: "5.31", Title: "Пространство имён пользователей хоста не используется совместно",
		Section: SectionRuntime, Severity: SeverityHigh, Scope: ScopeContainer, Automated: true, container: checkHostUserns},
	{ID: "5.32", Title: "Сокет Docker не смонтирован в контейнер",
		Section: SectionRuntime, Severity: SeverityCritical, Scope: ScopeContainer, Automated: true, container: checkDockerSocket},
}

// checkContainerUser — аудит п. 4.1 выполняется по запущенным контейнерам:
// --user 0 при запуске отменяет USER, заданный в образе.
func checkContainerUser(c *collector.Container, _ *collector.Snapshot) Outcome {
	user := ""
	if c.Inspect.Config != nil {
		user = c.Inspect.Config.User
	}
	if IsRootUser(user) {
		if user == "" {
			user = "не задан"
		}
		return fail("процесс контейнера работает от root (User: %s)", user)
	}
	return pass("User: %s", user)
}

func checkAppArmor(c *collector.Container, s *collector.Snapshot) Outcome {
	if !s.Daemon.HasSecurityOption("apparmor") {
		return na("AppArmor не поддерживается хостом")
	}
	p := c.Inspect.AppArmorProfile
	if p == "" || p == "unconfined" {
		return fail("профиль AppArmor не применён (%q)", p)
	}
	return pass("профиль AppArmor: %s", p)
}

func checkSELinux(c *collector.Container, s *collector.Snapshot) Outcome {
	if !s.Daemon.HasSecurityOption("selinux") {
		return na("SELinux не включён на хосте")
	}
	for _, opt := range c.HostConfig().SecurityOpt {
		if opt == "label=disable" || opt == "label:disable" {
			return fail("изоляция SELinux отключена (%s)", opt)
		}
	}
	for _, opt := range c.HostConfig().SecurityOpt {
		if strings.HasPrefix(opt, "label=") || strings.HasPrefix(opt, "label:") {
			return pass("параметры SELinux: %s", opt)
		}
	}
	return fail("параметры SELinux (label=...) не заданы")
}

func checkCapabilities(c *collector.Container, _ *collector.Snapshot) Outcome {
	hc := c.HostConfig()
	add := normalizeCaps(hc.CapAdd)
	var risky []string
	for _, cap := range add {
		if slices.Contains(dangerousCaps, cap) {
			risky = append(risky, cap)
		}
	}
	if len(risky) > 0 {
		return fail("добавлены опасные capabilities: %s", strings.Join(risky, ", "))
	}
	if len(add) > 0 {
		return warn("добавлены capabilities: %s; убедитесь в их необходимости", strings.Join(add, ", "))
	}
	if slices.Contains(normalizeCaps(hc.CapDrop), "ALL") {
		return pass("cap_drop: ALL")
	}
	return warn("используется набор capabilities по умолчанию; рекомендуется cap_drop: ALL и явное добавление нужных")
}

// normalizeCaps приводит "CAP_NET_ADMIN" и "net_admin" к "NET_ADMIN".
func normalizeCaps(caps []string) []string {
	out := make([]string, 0, len(caps))
	for _, c := range caps {
		out = append(out, strings.TrimPrefix(strings.ToUpper(c), "CAP_"))
	}
	return out
}

func checkPrivileged(c *collector.Container, _ *collector.Snapshot) Outcome {
	if c.HostConfig().Privileged {
		return fail("контейнер запущен с --privileged: все capabilities и доступ к устройствам хоста")
	}
	return pass("привилегированный режим не используется")
}

func checkSensitiveMounts(c *collector.Container, _ *collector.Snapshot) Outcome {
	var found []string
	for _, m := range c.Inspect.Mounts {
		if m.Type != "" && m.Type != "bind" {
			continue
		}
		if isSensitivePath(m.Source) {
			mode := "только чтение"
			if m.RW {
				mode = "ЧТЕНИЕ И ЗАПИСЬ"
			}
			found = append(found, fmt.Sprintf("%s → %s (%s)", m.Source, m.Destination, mode))
		}
	}
	if len(found) == 0 {
		return pass("чувствительные каталоги не смонтированы")
	}
	return fail("смонтированы каталоги хоста: %s", strings.Join(found, "; "))
}

func isSensitivePath(p string) bool {
	if p == "" {
		return false
	}
	p = path.Clean(p)
	for _, dir := range sensitiveHostDirs {
		if p == dir || (dir != "/" && strings.HasPrefix(p, dir+"/")) {
			return true
		}
	}
	return false
}

func checkSSHD(c *collector.Container, _ *collector.Snapshot) Outcome {
	if !c.ProcessesKnown {
		return na("контейнер не запущен, список процессов недоступен")
	}
	for _, p := range c.Processes {
		if sshdRe.MatchString(p) {
			return fail("обнаружен процесс sshd: %s", truncate(p, 80))
		}
	}
	return pass("процесс sshd не найден (%d процессов)", len(c.Processes))
}

// bindings объединяет публикации портов из конфигурации (HostConfig.PortBindings)
// и фактические привязки работающего контейнера (NetworkSettings.Ports): при
// запуске с -P конфигурация пуста, а порты всё равно открыты.
func bindings(c *collector.Container) []portBinding {
	var out []portBinding
	seen := map[string]bool{}
	add := func(ports map[string][]dockerapi.PortBinding) {
		for port, list := range ports {
			for _, b := range list {
				pb := portBinding{container: port, hostIP: b.HostIP, hostPort: b.HostPort}
				if pb.hostPort == "" && seen[pb.container] {
					continue // фактическая привязка уже учтена
				}
				if !seen[pb.String()] {
					seen[pb.String()] = true
					seen[pb.container] = true
					out = append(out, pb)
				}
			}
		}
	}
	if c.Inspect.NetworkSettings != nil {
		add(c.Inspect.NetworkSettings.Ports)
	}
	add(c.HostConfig().PortBindings)
	slices.SortFunc(out, func(a, b portBinding) int { return strings.Compare(a.String(), b.String()) })
	return out
}

type portBinding struct {
	container, hostIP, hostPort string
}

func (b portBinding) String() string {
	ip := b.hostIP
	if ip == "" {
		ip = "0.0.0.0"
	}
	return fmt.Sprintf("%s:%s→%s", ip, b.hostPort, b.container)
}

func checkPrivilegedPorts(c *collector.Container, _ *collector.Snapshot) Outcome {
	var found []string
	for _, b := range bindings(c) {
		start, _, _ := strings.Cut(b.hostPort, "-")
		if n, err := strconv.Atoi(start); err == nil && n > 0 && n < 1024 {
			found = append(found, b.String())
		}
	}
	if len(found) > 0 {
		return fail("опубликованы привилегированные порты: %s", strings.Join(found, ", "))
	}
	return pass("привилегированные порты не публикуются")
}

func checkOpenPorts(c *collector.Container, _ *collector.Snapshot) Outcome {
	bs := bindings(c)
	if len(bs) == 0 {
		return pass("порты на хосте не публикуются")
	}
	names := make([]string, 0, len(bs))
	for _, b := range bs {
		names = append(names, b.String())
	}
	return info("опубликовано портов: %d (%s); проверьте их необходимость", len(bs), strings.Join(names, ", "))
}

func checkHostNetwork(c *collector.Container, _ *collector.Snapshot) Outcome {
	if c.HostConfig().NetworkMode == "host" {
		return fail("network_mode: host — контейнер видит все сетевые интерфейсы хоста")
	}
	return pass("сетевой режим: %s", c.HostConfig().NetworkMode)
}

func checkMemoryLimit(c *collector.Container, _ *collector.Snapshot) Outcome {
	if m := c.HostConfig().Memory; m > 0 {
		return pass("лимит памяти: %d МиБ", m>>20)
	}
	return fail("лимит памяти не задан: контейнер может исчерпать память хоста")
}

func checkCPULimit(c *collector.Container, _ *collector.Snapshot) Outcome {
	hc := c.HostConfig()
	if hc.NanoCPUs > 0 {
		return pass("лимит CPU: %.2f ядра", float64(hc.NanoCPUs)/1e9)
	}
	if hc.CPUQuota > 0 {
		return pass("квота CPU: %d", hc.CPUQuota)
	}
	if hc.CPUShares > 0 && hc.CPUShares != 1024 {
		return pass("вес CPU (cpu-shares): %d", hc.CPUShares)
	}
	return fail("приоритет и квота CPU не заданы")
}

func checkReadonlyRootfs(c *collector.Container, _ *collector.Snapshot) Outcome {
	if c.HostConfig().ReadonlyRootfs {
		return pass("read_only: true")
	}
	return fail("корневая файловая система доступна для записи")
}

func checkBindInterface(c *collector.Container, _ *collector.Snapshot) Outcome {
	var wide []string
	for _, b := range bindings(c) {
		if b.hostIP == "" || b.hostIP == "0.0.0.0" || b.hostIP == "::" {
			wide = append(wide, b.String())
		}
	}
	if len(wide) > 0 {
		return fail("порты опубликованы на всех интерфейсах хоста: %s", strings.Join(wide, ", "))
	}
	if c.HostConfig().PublishAll && !c.Running() {
		return fail("контейнер создан с -P (publish all): при запуске все порты откроются на всех интерфейсах")
	}
	return pass("порты привязаны к конкретным адресам или не публикуются")
}

func checkRestartPolicy(c *collector.Container, _ *collector.Snapshot) Outcome {
	rp := c.HostConfig().RestartPolicy
	switch rp.Name {
	case "", "no":
		return pass("автоматический перезапуск выключен")
	case "on-failure":
		if rp.MaximumRetryCount > 0 && rp.MaximumRetryCount <= 5 {
			return pass("on-failure:%d", rp.MaximumRetryCount)
		}
		if rp.MaximumRetryCount == 0 {
			return fail("on-failure без ограничения числа попыток")
		}
		return fail("on-failure:%d — больше 5 попыток", rp.MaximumRetryCount)
	default:
		return fail("политика %q перезапускает контейнер бесконечно; используйте on-failure:5", rp.Name)
	}
}

func checkHostPID(c *collector.Container, _ *collector.Snapshot) Outcome {
	if c.HostConfig().PidMode == "host" {
		return fail("pid: host — контейнер видит и может сигналить процессам хоста")
	}
	return pass("собственное пространство PID")
}

func checkHostIPC(c *collector.Container, _ *collector.Snapshot) Outcome {
	if c.HostConfig().IpcMode == "host" {
		return fail("ipc: host — доступ к разделяемой памяти хоста")
	}
	return pass("режим IPC: %s", orDefault(c.HostConfig().IpcMode, "по умолчанию"))
}

func checkDevices(c *collector.Container, _ *collector.Snapshot) Outcome {
	devs := c.HostConfig().Devices
	if len(devs) == 0 {
		return pass("устройства хоста не пробрасываются")
	}
	names := make([]string, 0, len(devs))
	for _, d := range devs {
		names = append(names, fmt.Sprintf("%s (%s)", d.PathOnHost, orDefault(d.CgroupPermissions, "rwm")))
	}
	return warn("проброшены устройства хоста: %s", strings.Join(names, ", "))
}

func checkUlimits(c *collector.Container, _ *collector.Snapshot) Outcome {
	ul := c.HostConfig().Ulimits
	if len(ul) == 0 {
		return info("используются ulimit демона по умолчанию")
	}
	names := make([]string, 0, len(ul))
	for _, u := range ul {
		names = append(names, fmt.Sprintf("%s=%d:%d", u.Name, u.Soft, u.Hard))
	}
	return pass("ulimit переопределены: %s", strings.Join(names, ", "))
}

func checkMountPropagation(c *collector.Container, _ *collector.Snapshot) Outcome {
	var shared []string
	for _, m := range c.Inspect.Mounts {
		if m.Propagation == "shared" || m.Propagation == "rshared" {
			shared = append(shared, fmt.Sprintf("%s (%s)", m.Destination, m.Propagation))
		}
	}
	if len(shared) > 0 {
		return fail("монтирования с распространением shared: %s", strings.Join(shared, ", "))
	}
	return pass("режим shared не используется")
}

func checkHostUTS(c *collector.Container, _ *collector.Snapshot) Outcome {
	if c.HostConfig().UTSMode == "host" {
		return fail("uts: host — контейнер может менять имя хоста")
	}
	return pass("собственное пространство UTS")
}

func checkSeccomp(c *collector.Container, _ *collector.Snapshot) Outcome {
	for _, opt := range c.HostConfig().SecurityOpt {
		if opt == "seccomp=unconfined" || opt == "seccomp:unconfined" {
			return fail("профиль seccomp отключён (%s)", opt)
		}
	}
	return pass("профиль seccomp не отключён")
}

func checkCgroupParent(c *collector.Container, _ *collector.Snapshot) Outcome {
	if p := c.HostConfig().CgroupParent; p != "" {
		return warn("используется нестандартная родительская cgroup: %s", p)
	}
	return pass("cgroup по умолчанию")
}

func checkNoNewPrivileges(c *collector.Container, _ *collector.Snapshot) Outcome {
	for _, opt := range c.HostConfig().SecurityOpt {
		switch opt {
		case "no-new-privileges", "no-new-privileges:true", "no-new-privileges=true":
			return pass("no-new-privileges включён")
		}
	}
	return fail("security_opt no-new-privileges не задан: возможна эскалация через setuid-файлы")
}

func checkRuntimeHealth(c *collector.Container, _ *collector.Snapshot) Outcome {
	if !c.Running() {
		return na("контейнер не запущен")
	}
	h := c.Inspect.State.Health
	if h == nil {
		return fail("проверка состояния не настроена ни в образе, ни при запуске")
	}
	if h.Status == "unhealthy" {
		return warn("проверка состояния настроена, текущий статус: unhealthy (%d неудач подряд)", h.FailingStreak)
	}
	return pass("статус проверки состояния: %s", h.Status)
}

func checkPidsLimit(c *collector.Container, _ *collector.Snapshot) Outcome {
	if p := c.HostConfig().PidsLimit; p != nil && *p > 0 {
		return pass("pids_limit: %d", *p)
	}
	return fail("лимит числа процессов не задан: возможна fork-бомба")
}

func checkDefaultBridge(c *collector.Container, _ *collector.Snapshot) Outcome {
	switch c.HostConfig().NetworkMode {
	case "default", "bridge":
		return warn("контейнер подключён к сети bridge по умолчанию; используйте пользовательскую сеть")
	}
	return pass("сеть: %s", c.HostConfig().NetworkMode)
}

func checkHostUserns(c *collector.Container, _ *collector.Snapshot) Outcome {
	if c.HostConfig().UsernsMode == "host" {
		return fail("userns: host — изоляция пользователей отключена для контейнера")
	}
	return pass("пространство имён пользователей не разделяется с хостом")
}

func checkDockerSocket(c *collector.Container, _ *collector.Snapshot) Outcome {
	for _, m := range c.Inspect.Mounts {
		if path.Base(m.Source) == "docker.sock" || path.Base(m.Destination) == "docker.sock" {
			return fail("смонтирован сокет Docker: %s → %s — полный контроль над хостом", m.Source, m.Destination)
		}
	}
	return pass("сокет Docker не смонтирован")
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
