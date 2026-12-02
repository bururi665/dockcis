package rules

import (
	"strings"
	"testing"
	"time"

	"dockcis/agent/internal/collector"
	"dockcis/agent/internal/dockerapi"
)

func ptr[T any](v T) *T { return &v }

// hardened — контейнер, удовлетворяющий всем автоматическим проверкам раздела 5.
func hardened() collector.Container {
	return collector.Container{
		Inspect: dockerapi.ContainerJSON{
			ID:              "c-good",
			Name:            "/api",
			AppArmorProfile: "docker-default",
			State:           &dockerapi.ContainerState{Running: true, Status: "running", Health: &dockerapi.Health{Status: "healthy"}},
			Config:          &dockerapi.ContainerConfig{User: "app", Labels: map[string]string{}},
			HostConfig: &dockerapi.HostConfig{
				CapDrop:        []string{"ALL"},
				SecurityOpt:    []string{"no-new-privileges:true", "label=type:svirt_apache_t"},
				NetworkMode:    "app-net",
				ReadonlyRootfs: true,
				Memory:         256 << 20,
				NanoCPUs:       500_000_000,
				PidsLimit:      ptr[int64](100),
				RestartPolicy:  dockerapi.RestartPolicy{Name: "on-failure", MaximumRetryCount: 5},
				PortBindings:   map[string][]dockerapi.PortBinding{"8080/tcp": {{HostIP: "127.0.0.1", HostPort: "8088"}}},
				Ulimits:        []dockerapi.Ulimit{{Name: "nofile", Soft: 1024, Hard: 2048}},
			},
		},
		Processes:      []string{"/app/server"},
		ProcessesKnown: true,
	}
}

func snapshotWith(sec ...string) *collector.Snapshot {
	return &collector.Snapshot{Daemon: collector.Daemon{Info: dockerapi.Info{SecurityOptions: sec}}}
}

func ruleByID(t *testing.T, id string) Rule {
	t.Helper()
	for _, r := range All() {
		if r.ID == id {
			return r
		}
	}
	t.Fatalf("правило %s не найдено", id)
	return Rule{}
}

func TestHardenedContainerPassesAll(t *testing.T) {
	s := snapshotWith("name=apparmor", "name=selinux", "name=seccomp")
	c := hardened()
	for _, r := range containerRules {
		out := r.container(&c, s)
		if r.ID == "5.9" && out.Status == StatusInfo {
			continue // ручная проверка: опубликованный порт лишь перечисляется
		}
		if out.Status != StatusPass {
			t.Errorf("%s %s: %s (%s)", r.ID, r.Title, out.Status, out.Evidence)
		}
	}
}

func TestContainerViolations(t *testing.T) {
	cases := []struct {
		id     string
		mutate func(*collector.Container)
		want   Status
		substr string
	}{
		{"5.4", func(c *collector.Container) { c.Inspect.HostConfig.CapAdd = []string{"CAP_SYS_ADMIN"} }, StatusFail, "SYS_ADMIN"},
		{"5.4", func(c *collector.Container) { c.Inspect.HostConfig.CapAdd = []string{"NET_BIND_SERVICE"} }, StatusWarn, "NET_BIND_SERVICE"},
		{"5.4", func(c *collector.Container) { c.Inspect.HostConfig.CapDrop = nil }, StatusWarn, "по умолчанию"},
		{"5.5", func(c *collector.Container) { c.Inspect.HostConfig.Privileged = true }, StatusFail, "privileged"},
		{"5.6", func(c *collector.Container) {
			c.Inspect.Mounts = []dockerapi.MountPoint{{Type: "bind", Source: "/etc", Destination: "/host-etc", RW: true}}
		}, StatusFail, "ЧТЕНИЕ И ЗАПИСЬ"},
		{"5.6", func(c *collector.Container) {
			c.Inspect.Mounts = []dockerapi.MountPoint{{Type: "bind", Source: "/srv/data", Destination: "/data"}}
		}, StatusPass, ""},
		{"5.6", func(c *collector.Container) {
			c.Inspect.Mounts = []dockerapi.MountPoint{{Type: "volume", Source: "/var/lib/docker/volumes/x", Destination: "/data"}}
		}, StatusPass, ""},
		{"5.7", func(c *collector.Container) { c.Processes = []string{"/usr/sbin/sshd -D"} }, StatusFail, "sshd"},
		{"5.7", func(c *collector.Container) { c.ProcessesKnown = false }, StatusNA, ""},
		{"5.8", func(c *collector.Container) {
			c.Inspect.HostConfig.PortBindings = map[string][]dockerapi.PortBinding{"80/tcp": {{HostIP: "127.0.0.1", HostPort: "80"}}}
		}, StatusFail, "127.0.0.1:80"},
		{"5.9", func(c *collector.Container) {}, StatusInfo, "8088"},
		{"5.10", func(c *collector.Container) { c.Inspect.HostConfig.NetworkMode = "host" }, StatusFail, "host"},
		{"5.11", func(c *collector.Container) { c.Inspect.HostConfig.Memory = 0 }, StatusFail, ""},
		{"5.12", func(c *collector.Container) { c.Inspect.HostConfig.NanoCPUs = 0; c.Inspect.HostConfig.CPUShares = 1024 }, StatusFail, ""},
		{"5.12", func(c *collector.Container) { c.Inspect.HostConfig.NanoCPUs = 0; c.Inspect.HostConfig.CPUShares = 512 }, StatusPass, "512"},
		{"5.13", func(c *collector.Container) { c.Inspect.HostConfig.ReadonlyRootfs = false }, StatusFail, ""},
		{"5.14", func(c *collector.Container) {
			c.Inspect.HostConfig.PortBindings = map[string][]dockerapi.PortBinding{"8080/tcp": {{HostPort: "8080"}}}
		}, StatusFail, "0.0.0.0:8080"},
		{"5.15", func(c *collector.Container) {
			c.Inspect.HostConfig.RestartPolicy = dockerapi.RestartPolicy{Name: "always"}
		}, StatusFail, "always"},
		{"5.15", func(c *collector.Container) {
			c.Inspect.HostConfig.RestartPolicy = dockerapi.RestartPolicy{Name: "on-failure", MaximumRetryCount: 10}
		}, StatusFail, "10"},
		{"5.15", func(c *collector.Container) {
			c.Inspect.HostConfig.RestartPolicy = dockerapi.RestartPolicy{Name: "on-failure"}
		}, StatusFail, "без ограничения"},
		{"5.15", func(c *collector.Container) { c.Inspect.HostConfig.RestartPolicy = dockerapi.RestartPolicy{Name: "no"} }, StatusPass, ""},
		{"5.16", func(c *collector.Container) { c.Inspect.HostConfig.PidMode = "host" }, StatusFail, ""},
		{"5.17", func(c *collector.Container) { c.Inspect.HostConfig.IpcMode = "host" }, StatusFail, ""},
		{"5.18", func(c *collector.Container) {
			c.Inspect.HostConfig.Devices = []dockerapi.DeviceMapping{{PathOnHost: "/dev/sda"}}
		}, StatusWarn, "/dev/sda"},
		{"5.19", func(c *collector.Container) { c.Inspect.HostConfig.Ulimits = nil }, StatusInfo, ""},
		{"5.20", func(c *collector.Container) {
			c.Inspect.Mounts = []dockerapi.MountPoint{{Destination: "/mnt", Propagation: "rshared"}}
		}, StatusFail, "rshared"},
		{"5.21", func(c *collector.Container) { c.Inspect.HostConfig.UTSMode = "host" }, StatusFail, ""},
		{"5.22", func(c *collector.Container) { c.Inspect.HostConfig.SecurityOpt = []string{"seccomp=unconfined"} }, StatusFail, "unconfined"},
		{"5.25", func(c *collector.Container) { c.Inspect.HostConfig.CgroupParent = "/custom" }, StatusWarn, "/custom"},
		{"5.26", func(c *collector.Container) { c.Inspect.HostConfig.SecurityOpt = nil }, StatusFail, ""},
		{"5.27", func(c *collector.Container) { c.Inspect.State.Health = nil }, StatusFail, ""},
		{"5.27", func(c *collector.Container) { c.Inspect.State.Health.Status = "unhealthy" }, StatusWarn, "unhealthy"},
		{"5.27", func(c *collector.Container) { c.Inspect.State.Running = false }, StatusNA, ""},
		{"5.29", func(c *collector.Container) { c.Inspect.HostConfig.PidsLimit = ptr[int64](-1) }, StatusFail, ""},
		{"5.30", func(c *collector.Container) { c.Inspect.HostConfig.NetworkMode = "bridge" }, StatusWarn, ""},
		{"5.31", func(c *collector.Container) { c.Inspect.HostConfig.UsernsMode = "host" }, StatusFail, ""},
		{"5.32", func(c *collector.Container) {
			c.Inspect.Mounts = []dockerapi.MountPoint{{Type: "bind", Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock"}}
		}, StatusFail, "docker.sock"},
	}
	s := snapshotWith("name=apparmor", "name=selinux")
	for _, tc := range cases {
		c := hardened()
		tc.mutate(&c)
		out := ruleByID(t, tc.id).container(&c, s)
		if out.Status != tc.want || !strings.Contains(out.Evidence, tc.substr) {
			t.Errorf("%s: получено %s (%q), ожидалось %s с %q", tc.id, out.Status, out.Evidence, tc.want, tc.substr)
		}
	}
}

func TestLSMRulesNotApplicableWithoutHostSupport(t *testing.T) {
	c := hardened()
	c.Inspect.AppArmorProfile = ""
	s := snapshotWith("name=seccomp")
	for _, id := range []string{"5.2", "5.3"} {
		if out := ruleByID(t, id).container(&c, s); out.Status != StatusNA {
			t.Errorf("%s без поддержки на хосте должно быть NA, получено %s", id, out.Status)
		}
	}
	s = snapshotWith("name=apparmor")
	if out := ruleByID(t, "5.2").container(&c, s); out.Status != StatusFail {
		t.Errorf("5.2 при пустом профиле должно быть FAIL, получено %s", out.Status)
	}
}

func TestImageRules(t *testing.T) {
	now := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	cfg := Config{Now: now, MaxImageAge: 180 * 24 * time.Hour}
	bad := collector.Image{Inspect: dockerapi.ImageInspect{
		ID:       "sha256:bad",
		RepoTags: []string{"shop/web:latest"},
		Created:  "2024-01-15T10:00:00Z",
		Config: &dockerapi.ContainerConfig{
			Env:          []string{"PATH=/usr/bin", "DB_PASSWORD=supersecret", "API_TOKEN_FILE=/run/secrets/t"},
			ExposedPorts: map[string]struct{}{"22/tcp": {}, "80/tcp": {}},
			Healthcheck:  &dockerapi.HealthConfig{Test: []string{"NONE"}},
		},
	}, History: []dockerapi.HistoryItem{
		{CreatedBy: "ADD https://example.com/app.tgz /opt/ # buildkit"},
		{CreatedBy: "RUN |1 GITHUB_TOKEN=ghp_abcdef /bin/sh -c ./build.sh # buildkit"},
		{CreatedBy: "RUN /bin/sh -c apt-get update # buildkit"},
		{CreatedBy: "/bin/sh -c #(nop) ADD file:5d3b9e0f5a2c in / "},
	}}
	want := map[string]Status{
		"4.1": StatusFail, "4.4": StatusWarn, "4.6": StatusFail, "4.7": StatusFail,
		"4.9": StatusFail, "4.10": StatusFail, "EXT-3": StatusWarn, "EXT-4": StatusFail,
	}
	for _, r := range imageRules {
		out := r.image(&bad, cfg)
		if out.Status != want[r.ID] {
			t.Errorf("%s: %s (%s), ожидалось %s", r.ID, out.Status, out.Evidence, want[r.ID])
		}
		if strings.Contains(out.Evidence, "supersecret") || strings.Contains(out.Evidence, "ghp_abcdef") {
			t.Errorf("%s: секрет попал в отчёт открытым текстом: %s", r.ID, out.Evidence)
		}
	}

	good := collector.Image{Inspect: dockerapi.ImageInspect{
		ID: "sha256:good", RepoTags: []string{"shop/api:1.4.2"}, Created: "2026-09-20T10:00:00Z",
		Config: &dockerapi.ContainerConfig{
			User: "10001", Env: []string{"GPG_KEY=A035C8C19219BA821ECEA86B64E628F8D684696D"},
			Healthcheck: &dockerapi.HealthConfig{Test: []string{"CMD", "wget", "-qO-", "http://localhost:8080/health"}},
		},
	}, History: []dockerapi.HistoryItem{
		{CreatedBy: "RUN /bin/sh -c apk update && apk add --no-cache curl # buildkit"},
		{CreatedBy: "ADD alpine-minirootfs-3.22.1-x86_64.tar.gz / # buildkit"},
	}}
	for _, r := range imageRules {
		if out := r.image(&good, cfg); out.Status != StatusPass {
			t.Errorf("%s для корректного образа: %s (%s)", r.ID, out.Status, out.Evidence)
		}
	}
}

func TestIsRootUser(t *testing.T) {
	for _, u := range []string{"", "root", "0", "0:0", "root:root"} {
		if !IsRootUser(u) {
			t.Errorf("%q должен считаться root", u)
		}
	}
	for _, u := range []string{"app", "1000", "1000:1000", "nobody"} {
		if IsRootUser(u) {
			t.Errorf("%q не root", u)
		}
	}
}

func TestDaemonRules(t *testing.T) {
	s := &collector.Snapshot{
		Endpoint: collector.Endpoint{Transport: "tcp", Host: "tcp://10.0.0.5:2375"},
		Daemon: collector.Daemon{
			Info: dockerapi.Info{
				Debug: true, Driver: "aufs", LoggingDriver: "json-file", ExperimentalBuild: true,
				Swarm: dockerapi.SwarmInfo{LocalNodeState: "active"},
				RegistryConfig: &dockerapi.RegistryConfig{
					InsecureRegistryCIDRs: []string{"127.0.0.0/8", "10.0.0.0/8"},
					IndexConfigs:          map[string]dockerapi.IndexConfig{"docker.io": {Secure: true}, "registry.local:5000": {Secure: false}},
				},
			},
			Bridge: &dockerapi.Network{Options: map[string]string{}},
		},
	}
	want := map[string]Status{
		"2.1": StatusWarn, "2.2": StatusFail, "2.3": StatusFail, "2.5": StatusFail, "2.6": StatusFail,
		"2.7": StatusFail, "2.9": StatusFail, "2.12": StatusWarn, "2.13": StatusWarn, "2.15": StatusNA,
		"2.18": StatusFail, "4.5": StatusWarn, "5.1": StatusWarn,
	}
	for _, r := range daemonRules {
		out := r.daemon(s)
		if out.Status != want[r.ID] {
			t.Errorf("%s: %s (%s), ожидалось %s", r.ID, out.Status, out.Evidence, want[r.ID])
		}
	}
	if out := ruleByID(t, "2.5").daemon(s); strings.Contains(out.Evidence, "127.0.0.0/8") {
		t.Errorf("петлевая сеть не должна считаться нарушением: %s", out.Evidence)
	}

	secure := &collector.Snapshot{
		Endpoint: collector.Endpoint{Transport: "tcp", TLS: true},
		Env:      collector.ClientEnv{ContentTrust: true},
		Daemon: collector.Daemon{
			Info: dockerapi.Info{
				Driver: "overlay2", LoggingDriver: "syslog", LiveRestoreEnabled: true,
				SecurityOptions: []string{"name=userns", "name=rootless"},
				Plugins:         dockerapi.PluginsInfo{Authorization: []string{"opa-docker-authz"}},
			},
			Bridge: &dockerapi.Network{Options: map[string]string{"com.docker.network.bridge.enable_icc": "false"}},
		},
	}
	for _, r := range daemonRules {
		if out := r.daemon(secure); out.Status != StatusPass {
			t.Errorf("%s для защищённого демона: %s (%s)", r.ID, out.Status, out.Evidence)
		}
	}
}

func TestEvaluateWaiverAndOrder(t *testing.T) {
	bad := hardened()
	bad.Inspect.ID = "c-bad"
	bad.Inspect.Name = "/agent"
	bad.Inspect.Config.Labels = map[string]string{WaiveLabel: "5.32, 5.13"}
	bad.Inspect.HostConfig.ReadonlyRootfs = false
	bad.Inspect.HostConfig.Privileged = true
	bad.Inspect.Mounts = []dockerapi.MountPoint{{Type: "bind", Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock"}}

	s := snapshotWith()
	s.Containers = []collector.Container{bad, hardened()}
	s.Images = []collector.Image{{Inspect: dockerapi.ImageInspect{ID: "sha256:x", RepoTags: []string{"x:1"}}}}
	findings := Evaluate(s, DefaultConfig())

	want := len(daemonRules) + len(imageRules) + 2*len(containerRules)
	if len(findings) != want {
		t.Fatalf("ожидалось %d результатов, получено %d", want, len(findings))
	}
	status := map[string]Status{}
	for _, f := range findings {
		if f.Target.Name == "agent" {
			status[f.RuleID] = f.Status
		}
	}
	if status["5.32"] != StatusWaived || status["5.13"] != StatusWaived {
		t.Errorf("исключения по метке не применены: 5.32=%s 5.13=%s", status["5.32"], status["5.13"])
	}
	if status["5.5"] != StatusFail {
		t.Errorf("правило без исключения должно остаться FAIL, получено %s", status["5.5"])
	}
	// порядок: демон → образы → контейнеры; внутри объекта — по номеру правила
	if findings[0].Target.Kind != ScopeDaemon || findings[len(findings)-1].Target.Kind != ScopeContainer {
		t.Error("нарушен порядок групп результатов")
	}
}

func TestSafeCallRecoversPanic(t *testing.T) {
	out := safeCall(func() Outcome { panic("boom") })
	if out.Status != StatusError || !strings.Contains(out.Evidence, "boom") {
		t.Fatalf("паника должна превращаться в ERROR: %+v", out)
	}
}

func TestRegistryIntegrity(t *testing.T) {
	seen := map[string]bool{}
	all := All()
	for i, r := range all {
		key := r.ID + "/" + string(r.Scope)
		if seen[key] {
			t.Errorf("дубликат правила %s", key)
		}
		seen[key] = true
		if r.Title == "" || r.Section == "" || SeverityRank(r.Severity) == 0 {
			t.Errorf("правило %s описано не полностью", r.ID)
		}
		n := 0
		for _, fn := range []bool{r.daemon != nil, r.image != nil, r.container != nil} {
			if fn {
				n++
			}
		}
		if n != 1 {
			t.Errorf("правило %s должно иметь ровно одну функцию проверки", r.ID)
		}
		if i > 0 && CompareIDs(all[i-1].ID, r.ID) > 0 {
			t.Errorf("нарушен порядок: %s перед %s", all[i-1].ID, r.ID)
		}
	}
	if len(all) < 45 {
		t.Errorf("ожидалось не менее 45 правил, получено %d", len(all))
	}
}

func TestCompareIDs(t *testing.T) {
	if CompareIDs("2.9", "2.10") >= 0 || CompareIDs("5.32", "EXT-1") >= 0 || CompareIDs("EXT-3", "EXT-4") >= 0 {
		t.Fatal("неверное упорядочивание идентификаторов")
	}
	if CompareIDs("4.1", "4.1") != 0 {
		t.Fatal("равные идентификаторы")
	}
}

func TestMaskSecret(t *testing.T) {
	if MaskSecret("ab") != "***" || MaskSecret("password") != "pa***" {
		t.Fatal("маскирование")
	}
}

func BenchmarkEvaluate(b *testing.B) {
	s := snapshotWith("name=apparmor")
	for i := 0; i < 500; i++ {
		c := hardened()
		c.Inspect.ID = strings.Repeat("c", i%7+1)
		s.Containers = append(s.Containers, c)
	}
	cfg := DefaultConfig()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		Evaluate(s, cfg)
	}
}

func TestReviewFixesRules(t *testing.T) {
	s := snapshotWith("name=selinux")

	// 4.1 для контейнера: --user 0 отменяет USER образа
	c := hardened()
	c.Inspect.Config.User = "0:0"
	if out := ruleByScope(t, "4.1", ScopeContainer).container(&c, s); out.Status != StatusFail {
		t.Errorf("4.1 контейнер от root: %s", out.Status)
	}

	// 5.3: label=disable отключает SELinux
	c = hardened()
	c.Inspect.HostConfig.SecurityOpt = []string{"label=disable"}
	if out := ruleByID(t, "5.3").container(&c, s); out.Status != StatusFail {
		t.Errorf("5.3 label=disable: %s", out.Status)
	}

	// 5.14 / 5.9: порты, опубликованные через -P, видны только в NetworkSettings
	c = hardened()
	c.Inspect.HostConfig.PortBindings = nil
	c.Inspect.HostConfig.PublishAll = true
	c.Inspect.NetworkSettings = &dockerapi.NetworkSettings{Ports: map[string][]dockerapi.PortBinding{
		"8080/tcp": {{HostIP: "0.0.0.0", HostPort: "32768"}},
	}}
	if out := ruleByID(t, "5.14").container(&c, s); out.Status != StatusFail || !strings.Contains(out.Evidence, "32768") {
		t.Errorf("5.14 с -P: %s %s", out.Status, out.Evidence)
	}
	if out := ruleByID(t, "5.9").container(&c, s); out.Status != StatusInfo {
		t.Errorf("5.9 с -P: %s", out.Status)
	}
	c.Inspect.State.Running = false
	c.Inspect.NetworkSettings = nil
	if out := ruleByID(t, "5.14").container(&c, s); out.Status != StatusFail {
		t.Errorf("5.14 остановленный контейнер с -P: %s", out.Status)
	}
}

func ruleByScope(t *testing.T, id string, scope Scope) Rule {
	t.Helper()
	for _, r := range All() {
		if r.ID == id && r.Scope == scope {
			return r
		}
	}
	t.Fatalf("правило %s/%s не найдено", id, scope)
	return Rule{}
}

func TestRedactSecretsInEvidence(t *testing.T) {
	img := collector.Image{Inspect: dockerapi.ImageInspect{ID: "sha256:z", RepoTags: []string{"z:1"}, Config: &dockerapi.ContainerConfig{}},
		History: []dockerapi.HistoryItem{
			{CreatedBy: "RUN |1 NPM_TOKEN=npm_SuperSecret123 /bin/sh -c apt-get update # buildkit"},
			{CreatedBy: "ADD https://deploy:ghp_token@git.example.com/app.tgz /opt/ # buildkit"},
		}}
	s := snapshotWith()
	s.Images = []collector.Image{img}
	for _, f := range Evaluate(s, DefaultConfig()) {
		if strings.Contains(f.Evidence, "SuperSecret123") || strings.Contains(f.Evidence, "ghp_token") {
			t.Errorf("%s: секрет в обосновании: %s", f.RuleID, f.Evidence)
		}
	}
	if got := Redact("x https://u:p@h/y API_KEY=abcdef"); got != "x https://***@h/y API_KEY=ab***" {
		t.Errorf("Redact: %q", got)
	}
	if Redact(Redact("TOKEN=abcdef")) != Redact("TOKEN=abcdef") {
		t.Error("Redact должен быть идемпотентным")
	}
}

func TestOverwrittenEnvSecretDetected(t *testing.T) {
	img := collector.Image{Inspect: dockerapi.ImageInspect{Config: &dockerapi.ContainerConfig{Env: []string{"API_TOKEN="}}},
		History: []dockerapi.HistoryItem{{CreatedBy: "ENV API_TOKEN="}, {CreatedBy: "ENV API_TOKEN=abc123"}}}
	out := ruleByScope(t, "4.10", ScopeImage).image(&img, DefaultConfig())
	if out.Status != StatusFail {
		t.Fatalf("затёртый секрет остаётся в истории: %s %s", out.Status, out.Evidence)
	}
}

func TestIncompleteCollectionGivesError(t *testing.T) {
	s := snapshotWith() // InfoOK = false
	s.Images = []collector.Image{{Inspect: dockerapi.ImageInspect{ID: "sha256:h", RepoTags: []string{"h:1"}, Config: &dockerapi.ContainerConfig{User: "app"}},
		HistoryErr: "timeout"}}
	status := map[string]Status{}
	for _, f := range Evaluate(s, DefaultConfig()) {
		status[f.RuleID+"/"+string(f.Target.Kind)] = f.Status
	}
	for _, id := range []string{"2.3", "2.5", "2.6", "2.18", "5.1"} {
		if status[id+"/daemon"] != StatusError {
			t.Errorf("%s без /info должно быть ERROR, получено %s", id, status[id+"/daemon"])
		}
	}
	if status["2.7/daemon"] == StatusError {
		t.Error("2.7 не зависит от /info")
	}
	for _, id := range []string{"4.7", "4.9", "4.10"} {
		if status[id+"/image"] != StatusError {
			t.Errorf("%s без истории должно быть ERROR, получено %s", id, status[id+"/image"])
		}
	}
}

func TestWaiverNotInheritedFromImage(t *testing.T) {
	c := hardened()
	c.Inspect.HostConfig.Privileged = true
	c.Inspect.Config.Labels = map[string]string{WaiveLabel: "5.5"}
	c.ImageLabels = map[string]string{WaiveLabel: "5.5"} // метка пришла из образа
	s := snapshotWith()
	s.Containers = []collector.Container{c}
	s.Images = []collector.Image{{Inspect: dockerapi.ImageInspect{ID: "sha256:w", RepoTags: []string{"w:1"},
		Config: &dockerapi.ContainerConfig{Labels: map[string]string{WaiveLabel: "4.1"}}}}}
	for _, f := range Evaluate(s, DefaultConfig()) {
		if f.Status == StatusWaived {
			t.Errorf("исключение из метки образа не должно применяться: %s %s", f.RuleID, f.Target.Name)
		}
	}
}
