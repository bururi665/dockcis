"""Статический анализ Dockerfile."""

from __future__ import annotations

import pytest

from dockcis.dockerfile import DockerfileLinter, parse
from dockcis.models import Status

BAD = """\
# syntax=docker/dockerfile:1
FROM python:latest
ENV DB_PASSWORD=supersecret \\
    APP_ENV=prod
ARG GITHUB_TOKEN=ghp_123456
RUN apt-get update
ADD https://example.com/tool.tar.gz /opt/
EXPOSE 22 8000
CMD ["python", "app.py"]
"""

GOOD = """\
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY . .
RUN apk update && apk add --no-cache git && go build -o /app ./cmd/app

FROM alpine:3.22
RUN addgroup -S app && adduser -S -G app app
COPY --from=build /app /usr/local/bin/app
ENV DB_PASSWORD_FILE=/run/secrets/db
USER app
EXPOSE 8080
HEALTHCHECK --interval=30s CMD wget -qO- http://localhost:8080/health || exit 1
ENTRYPOINT ["app"]
"""


@pytest.fixture
def linter(catalog) -> DockerfileLinter:
    return DockerfileLinter(catalog)


def statuses(findings) -> dict[str, Status]:
    return {f.rule_id: f.status for f in findings}


def test_parse_continuations_and_comments() -> None:
    instrs = parse(BAD)
    assert [i.keyword for i in instrs][:3] == ["FROM", "ENV", "ARG"]
    env = instrs[1]
    assert env.line == 3 and "APP_ENV=prod" in env.args


def test_parse_custom_escape() -> None:
    instrs = parse("# escape=`\nFROM mcr.microsoft.com/windows:ltsc2022\nRUN dir `\n  c:\\\n")
    assert instrs[-1].keyword == "RUN" and "c:\\" in instrs[-1].args


def test_bad_dockerfile(linter) -> None:
    findings = linter.lint(BAD)
    st = statuses(findings)
    assert st == {
        "4.1": Status.FAIL,
        "4.6": Status.FAIL,
        "4.7": Status.FAIL,
        "4.9": Status.FAIL,
        "4.10": Status.FAIL,
        "EXT-3": Status.WARN,
        "EXT-4": Status.FAIL,
    }
    secrets = next(f for f in findings if f.rule_id == "4.10")
    assert "supersecret" not in secrets.evidence and "ghp_123456" not in secrets.evidence
    assert "DB_PASSWORD" in secrets.evidence and "GITHUB_TOKEN" in secrets.evidence
    assert next(f for f in findings if f.rule_id == "4.7").line == 6
    assert all(f.remediation for f in findings if f.status == Status.FAIL)


def test_good_dockerfile(linter) -> None:
    findings = linter.lint(GOOD, name="services/app/Dockerfile")
    assert all(f.status == Status.PASS for f in findings), [
        (f.rule_id, f.evidence) for f in findings if f.status != Status.PASS
    ]
    assert findings[0].target.name == "services/app/Dockerfile"


def test_root_user_and_local_add(linter) -> None:
    text = "FROM alpine:3.22\nADD app.tar.gz /app/\nUSER root\nHEALTHCHECK NONE\n"
    st = statuses(linter.lint(text))
    assert st["4.1"] == Status.FAIL
    assert st["4.9"] == Status.WARN
    assert st["4.6"] == Status.FAIL


def test_user_only_in_build_stage_is_not_enough(linter) -> None:
    text = "FROM alpine:3.22 AS b\nUSER app\nFROM alpine:3.22\nCOPY --from=b /x /x\n"
    assert statuses(linter.lint(text))["4.1"] == Status.FAIL


def test_stage_reference_and_digest_not_flagged_as_latest(linter) -> None:
    text = (
        "FROM node@sha256:" + "a" * 64 + " AS deps\nFROM deps\n"
        "FROM registry.local:5000/team/base:2.1\n"
    )
    assert statuses(linter.lint(text))["EXT-3"] == Status.PASS
    assert statuses(linter.lint("FROM registry.local:5000/team/base\n"))["EXT-3"] == Status.WARN


def test_missing_from_rejected(linter) -> None:
    with pytest.raises(ValueError, match="FROM"):
        linter.lint("RUN echo hi\n")


def test_env_space_form(linter) -> None:
    text = "FROM alpine:3.22\nENV API_KEY abcdef\n"
    f = next(f for f in linter.lint(text) if f.rule_id == "4.10")
    assert f.status == Status.FAIL and "ab***" in f.evidence


def test_stage_inheritance(linter) -> None:
    text = (
        "FROM alpine:3.22 AS base\nUSER app\nHEALTHCHECK CMD true\nEXPOSE 22\n"
        "FROM golang:1.26 AS build\nRUN go build\n"
        "FROM base\nCOPY --from=build /app /app\n"
    )
    st = statuses(linter.lint(text))
    assert st["4.1"] == Status.PASS and st["4.6"] == Status.PASS
    assert st["EXT-4"] == Status.FAIL
