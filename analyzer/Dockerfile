# syntax=docker/dockerfile:1
FROM python:3.13-slim-bookworm AS build
WORKDIR /src
COPY requirements.txt ./
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt
COPY pyproject.toml README.md ./
COPY dockcis ./dockcis
RUN pip install --no-cache-dir --no-deps --prefix=/install .

FROM python:3.13-slim-bookworm
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DOCKCIS_DB_PATH=/data/dockcis.db
RUN groupadd -g 10001 app && useradd -u 10001 -g app -M -s /usr/sbin/nologin app \
 && mkdir /data && chown app:app /data
COPY --from=build /install /usr/local
USER app
WORKDIR /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=2)"
ENTRYPOINT ["dockcis"]
CMD ["serve", "--bind", "0.0.0.0", "--port", "8080"]
