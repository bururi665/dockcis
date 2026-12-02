# DockCIS — аудит Docker по CIS Docker Benchmark

Инструмент для анализа конфигураций Docker-образов и запущенных контейнеров на
соответствие **CIS Docker Benchmark v1.6.0**: выявляет небезопасные настройки
(привилегированный режим, смонтированный сокет Docker, общие с хостом пространства
имён, секреты в образах, устаревшие дистрибутивы и т. п.), оценивает уровень
соответствия и формирует отчёты с рекомендациями по исправлению.

Курсовой проект по дисциплине «Методы и технологии программирования», вариант 6.

## Возможности

- 50 правил разделов 2 (демон), 4 (образы) и 5 (среда выполнения) стандарта;
- проверка сроков поддержки базового дистрибутива образа и Docker Engine (данные endoflife.date);
- статический анализ Dockerfile до сборки;
- оценка соответствия (A–F, взвешенный процент), история сканирований и их сравнение;
- обоснованные исключения меткой контейнера `org.dockcis.waive`;
- веб-интерфейс, REST API (OpenAPI на `/docs`), командная строка с кодом возврата для CI;
- отчёты HTML, JSON, SARIF 2.1.0 (GitHub Code Scanning) и CSV.

## Архитектура

```
браузер / CI ──► analyzer (Python, FastAPI) ──HTTP+токен──► agent (Go) ──► Docker Engine API
                     │ SQLite: история                     единственный компонент
                     │ каталог рекомендаций, EOL            с доступом к docker.sock
```

- `agent/` — Go-агент: клиент Docker Engine API (unix, npipe, tcp+TLS), параллельный
  сбор фактов, правила CIS, JSON-отчёт `dockcis.report/v1`, режимы CLI и HTTP.
- `analyzer/` — Python-анализатор: рекомендации, проверки EOL, оценка, хранилище,
  веб-интерфейс, экспорт отчётов, линтер Dockerfile.
- `demo/` — демонстрационный стенд с небезопасными и защищёнными контейнерами.
- `docs/` — пояснительная записка, диаграммы (Mermaid), снимки экрана.

## Быстрый старт (Docker Compose)

```bash
cp .env.example .env          # задайте DOCKCIS_AGENT_TOKEN и при необходимости DOCKCIS_PORT
docker compose up -d --build
```

Интерфейс: <http://127.0.0.1:8080> (порт меняется переменной `DOCKCIS_PORT`).
Кнопка «Запустить сканирование» проверяет демон, все образы и контейнеры хоста.

Демонстрационный стенд и его «исправление»:

```bash
docker compose -f demo/docker-compose.yml up -d --build
docker compose -f demo/docker-compose.yml -f demo/docker-compose.remediated.yml up -d legacy-web
```

## Командная строка

Агент без анализатора:

```bash
cd agent && go build -o ../bin/dockcis-agent ./cmd/dockcis-agent
bin/dockcis-agent scan --format text --deep          # текстовая сводка
bin/dockcis-agent scan --image myapp:1.0 --fail-on high > report.json
bin/dockcis-agent rules                               # перечень правил
```

Анализатор:

```bash
cd analyzer && pip install -e .
dockcis scan --agent-bin ../bin/dockcis-agent -f html -o report.html --save
dockcis analyze report.json -f sarif -o dockcis.sarif --fail-on high
dockcis lint-dockerfile Dockerfile --fail-on high
dockcis history && dockcis diff 1 2
dockcis serve --port 8080
dockcis eol-update -o dockcis/data/eol_snapshot.json
```

Код возврата 2 означает нарушения не ниже уровня `--fail-on`.

## REST API

| Метод | Путь | Назначение |
|---|---|---|
| GET | `/api/health` | состояние сервиса |
| GET | `/api/rules` | правила с рекомендациями |
| GET | `/api/scans`, `/api/scans/{id}` | история и результат сканирования |
| POST | `/api/scans` | запустить сканирование (JSON, `X-API-Key`) |
| POST | `/api/scans/import` | импортировать отчёт агента (JSON, `X-API-Key`) |
| GET | `/api/scans/{a}/diff/{b}` | сравнение сканирований |
| POST | `/api/dockerfile/lint` | проверка Dockerfile |

## Настройки анализатора

| Переменная | По умолчанию | Назначение |
|---|---|---|
| `DOCKCIS_AGENT_URL` | — | адрес агента в режиме `serve` |
| `DOCKCIS_AGENT_TOKEN` | — | токен агента |
| `DOCKCIS_AGENT_BIN` | `dockcis-agent` | агент-подпроцесс, если URL не задан |
| `DOCKCIS_DB_PATH` | `data/dockcis.db` | база истории (SQLite) |
| `DOCKCIS_API_TOKEN` | — | токен для изменяющих запросов API |
| `DOCKCIS_DEEP_SCAN` | `true` | читать `/etc/os-release` образов |
| `DOCKCIS_SCAN_CONTAINERS`, `DOCKCIS_SCAN_IMAGES` | — | область сканирования по умолчанию |

## Разработка и проверки

```bash
make test       # go test -race + pytest с покрытием
make lint       # gofmt, go vet, ruff
make security   # gosec, govulncheck, bandit, pip-audit
```

Текущее состояние: 113 тестов (51 Go, 62 Python), покрытие 85,1 % (агент) и
94 % (анализатор); gosec, bandit, ruff — 0 замечаний; govulncheck и pip-audit —
известных уязвимостей нет. Конвейер — `.github/workflows/ci.yml`.

## Ограничения

Не проверяются разделы 1, 3 и 6 стандарта (требуют доступа к файловой системе хоста)
и уязвимости пакетов внутри образов — для этого используйте Trivy или Grype вместе
с DockCIS (оба поддерживают SARIF).
