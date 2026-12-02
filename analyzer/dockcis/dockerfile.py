"""Статический анализ Dockerfile по правилам раздела 4 CIS Docker Benchmark.

Проверка Dockerfile до сборки дополняет проверку готового образа агентом:
нарушение находится в момент коммита, а не после публикации образа.
Используются те же идентификаторы правил, что и у агента.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass

from dockcis.catalog import Catalog
from dockcis.models import Finding, Severity, Status, Target

SECTION_IMAGES = "4 Образы контейнеров и файлы сборки"
SECTION_EXT = "EXT Дополнительные проверки"

SECRET_NAME_RE = re.compile(
    r"(passw(or)?d|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)",
    re.IGNORECASE,
)
INDEX_UPDATE_RE = re.compile(
    r"\b(apt-get|apt|apk|yum|dnf|microdnf|zypper)\s+(-\S+\s+)*(update|makecache|refresh)\b"
)
INSTALL_RE = re.compile(r"\b(install|add|upgrade)\b")
ADMIN_PORTS = {
    "22": "SSH",
    "23": "Telnet",
    "2375": "Docker API",
    "2376": "Docker API",
    "3389": "RDP",
    "5900": "VNC",
}
ROOT_USERS = {"", "root", "0"}


@dataclass(frozen=True)
class Instruction:
    line: int  # номер первой строки инструкции
    keyword: str
    args: str


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    section: str
    severity: Severity


RULES = {
    "4.1": Rule(
        "4.1",
        "Для контейнера создан непривилегированный пользователь (USER)",
        SECTION_IMAGES,
        Severity.HIGH,
    ),
    "4.6": Rule("4.6", "В образ добавлена инструкция HEALTHCHECK", SECTION_IMAGES, Severity.MEDIUM),
    "4.7": Rule(
        "4.7",
        "Обновление индекса пакетов не выполняется отдельной инструкцией",
        SECTION_IMAGES,
        Severity.LOW,
    ),
    "4.9": Rule("4.9", "Вместо ADD используется COPY", SECTION_IMAGES, Severity.LOW),
    "4.10": Rule(
        "4.10",
        "Секреты не хранятся в образе (ENV, ARG, инструкции сборки)",
        SECTION_IMAGES,
        Severity.HIGH,
    ),
    "EXT-3": Rule(
        "EXT-3", "Образ не используется по плавающему тегу latest", SECTION_EXT, Severity.LOW
    ),
    "EXT-4": Rule(
        "EXT-4",
        "Образ не открывает порты удалённого администрирования",
        SECTION_EXT,
        Severity.MEDIUM,
    ),
}


def parse(text: str) -> list[Instruction]:
    """Разбирает Dockerfile: комментарии, переносы строк через «\\» или escape-символ."""
    escape = "\\"
    lines = text.splitlines()
    for raw in lines[:5]:  # директивы парсера допустимы только в начале файла
        m = re.match(r"#\s*escape\s*=\s*(\S)", raw.strip())
        if m:
            escape = m.group(1)
    out: list[Instruction] = []
    buf: list[str] = []
    start = 0
    for no, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if buf and stripped.startswith("#"):
            continue  # комментарий внутри многострочной инструкции
        if not buf:
            start = no
        if stripped.endswith(escape):
            buf.append(stripped[:-1].rstrip())
            continue
        buf.append(stripped)
        joined = " ".join(p for p in buf if p)
        keyword, _, args = joined.partition(" ")
        out.append(Instruction(start, keyword.upper(), args.strip()))
        buf = []
    if buf:
        joined = " ".join(p for p in buf if p)
        keyword, _, args = joined.partition(" ")
        out.append(Instruction(start, keyword.upper(), args.strip()))
    return out


def _stages(instrs: list[Instruction]) -> list[tuple[str, str, list[Instruction]]]:
    """Делит Dockerfile на стадии: (псевдоним, базовый образ, инструкции)."""
    stages: list[tuple[str, str, list[Instruction]]] = []
    for ins in instrs:
        if ins.keyword == "FROM":
            parts = [p for p in ins.args.split() if not p.startswith("--")]
            base = parts[0].lower() if parts else ""
            alias = parts[2].lower() if len(parts) >= 3 and parts[1].upper() == "AS" else ""
            stages.append((alias, base, [ins]))
        elif stages:
            stages[-1][2].append(ins)
    return stages


def _final_stage(instrs: list[Instruction]) -> list[Instruction]:
    """Инструкции итоговой стадии вместе с унаследованными: при FROM <стадия>
    образ получает USER, HEALTHCHECK и EXPOSE этой стадии."""
    stages = _stages(instrs)
    by_alias = {alias: i for i, (alias, _, _) in enumerate(stages) if alias}
    chain: list[Instruction] = []
    idx: int | None = len(stages) - 1
    while idx is not None:
        _, base, body = stages[idx]
        chain = body + chain
        parent = by_alias.get(base)
        idx = parent if parent is not None and parent < idx else None
    return chain


def _env_pairs(args: str) -> list[tuple[str, str]]:
    """ENV/ARG поддерживают формы «KEY=value KEY2=value2» и «KEY value»."""
    try:
        tokens = shlex.split(args, posix=True)
    except ValueError:
        tokens = args.split()
    if tokens and "=" not in tokens[0]:
        return [(tokens[0], " ".join(tokens[1:]))]
    pairs = []
    for tok in tokens:
        key, sep, value = tok.partition("=")
        pairs.append((key, value if sep else ""))
    return pairs


def _mask(value: str) -> str:
    return value[:2] + "***" if len(value) > 2 else "***"


class DockerfileLinter:
    def __init__(self, catalog: Catalog | None = None):
        self.catalog = catalog

    def _finding(
        self, rule_id: str, target: Target, status: Status, evidence: str, line: int | None = None
    ) -> Finding:
        r = RULES[rule_id]
        entry = self.catalog.get(rule_id) if self.catalog else None
        return Finding(
            rule_id=r.rule_id,
            title=r.title,
            section=r.section,
            severity=r.severity,
            status=status,
            target=target,
            evidence=evidence,
            line=line,
            remediation=entry.remediation if entry else "",
            fix=entry.fix if entry else "",
            source="analyzer",
        )

    def lint(self, text: str, name: str = "Dockerfile") -> list[Finding]:
        instrs = parse(text)
        target = Target(kind="dockerfile", name=name)
        if not any(i.keyword == "FROM" for i in instrs):
            raise ValueError("в Dockerfile нет инструкции FROM")
        final = _final_stage(instrs)
        return [
            self._check_user(final, target),
            self._check_healthcheck(final, target),
            self._check_update(instrs, target),
            self._check_add(instrs, target),
            self._check_secrets(instrs, target),
            self._check_latest(instrs, target),
            self._check_ports(final, target),
        ]

    def _check_user(self, final: list[Instruction], t: Target) -> Finding:
        users = [i for i in final if i.keyword == "USER"]
        if not users:
            return self._finding(
                "4.1",
                t,
                Status.FAIL,
                "в итоговой стадии нет USER: процесс будет запущен от root",
                final[0].line,
            )
        last = users[-1]
        name = last.args.split(":", 1)[0].strip()
        if name in ROOT_USERS:
            return self._finding("4.1", t, Status.FAIL, f"USER {last.args} — это root", last.line)
        return self._finding("4.1", t, Status.PASS, f"USER {last.args}", last.line)

    def _check_healthcheck(self, final: list[Instruction], t: Target) -> Finding:
        hcs = [i for i in final if i.keyword == "HEALTHCHECK"]
        if not hcs:
            return self._finding(
                "4.6",
                t,
                Status.FAIL,
                "HEALTHCHECK не задан (если он не унаследован от базового образа)",
                final[0].line,
            )
        last = hcs[-1]
        if last.args.upper().startswith("NONE"):
            return self._finding(
                "4.6", t, Status.FAIL, "HEALTHCHECK NONE отключает проверку", last.line
            )
        return self._finding("4.6", t, Status.PASS, f"HEALTHCHECK {last.args[:60]}", last.line)

    def _check_update(self, instrs: list[Instruction], t: Target) -> Finding:
        for i in instrs:
            if i.keyword != "RUN" or not INDEX_UPDATE_RE.search(i.args):
                continue
            if not INSTALL_RE.search(INDEX_UPDATE_RE.sub("", i.args)):
                return self._finding(
                    "4.7",
                    t,
                    Status.FAIL,
                    f"обновление индекса без установки: RUN {i.args[:80]}",
                    i.line,
                )
        return self._finding("4.7", t, Status.PASS, "отдельных команд update нет")

    def _check_add(self, instrs: list[Instruction], t: Target) -> Finding:
        adds = [i for i in instrs if i.keyword == "ADD"]
        if not adds:
            return self._finding("4.9", t, Status.PASS, "ADD не используется")
        for i in adds:
            srcs = [a for a in i.args.split() if not a.startswith("--")]
            if any(s.startswith(("http://", "https://")) for s in srcs[:-1]):
                return self._finding(
                    "4.9", t, Status.FAIL, f"ADD загружает файл по сети: ADD {i.args[:80]}", i.line
                )
        first = adds[0]
        return self._finding(
            "4.9",
            t,
            Status.WARN,
            f"используется ADD (строка {first.line}); замените на COPY",
            first.line,
        )

    def _check_secrets(self, instrs: list[Instruction], t: Target) -> Finding:
        found = []
        line = None
        for i in instrs:
            if i.keyword not in ("ENV", "ARG"):
                continue
            for key, value in _env_pairs(i.args):
                if SECRET_NAME_RE.search(key) and value and not key.upper().endswith("_FILE"):
                    found.append(f"{i.keyword} {key}={_mask(value)} (строка {i.line})")
                    line = line or i.line
        if found:
            return self._finding(
                "4.10", t, Status.FAIL, "секреты в инструкциях сборки: " + ", ".join(found), line
            )
        return self._finding("4.10", t, Status.PASS, "секретов в ENV/ARG не найдено")

    def _check_latest(self, instrs: list[Instruction], t: Target) -> Finding:
        stages = set()
        for i in instrs:
            if i.keyword != "FROM":
                continue
            parts = [p for p in i.args.split() if not p.startswith("--")]
            if not parts:
                continue
            image = parts[0]
            if len(parts) >= 3 and parts[1].upper() == "AS":
                stages.add(parts[2].lower())
            if image.lower() in stages or image == "scratch" or "@sha256:" in image:
                continue
            name_part = image.rsplit("/", 1)[-1]
            if ":" not in name_part or name_part.endswith(":latest"):
                return self._finding(
                    "EXT-3", t, Status.WARN, f"FROM {image}: тег не зафиксирован", i.line
                )
        return self._finding("EXT-3", t, Status.PASS, "версии базовых образов зафиксированы")

    def _check_ports(self, final: list[Instruction], t: Target) -> Finding:
        for i in final:
            if i.keyword != "EXPOSE":
                continue
            for p in i.args.split():
                port = p.split("/", 1)[0]
                if port in ADMIN_PORTS:
                    return self._finding(
                        "EXT-4", t, Status.FAIL, f"EXPOSE {p} ({ADMIN_PORTS[port]})", i.line
                    )
        return self._finding("EXT-4", t, Status.PASS, "портов удалённого администрирования нет")
