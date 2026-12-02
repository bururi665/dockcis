# syntax=docker/dockerfile:1
# Сборка агента: статический бинарник без cgo в минимальном образе.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=1.0.0
RUN CGO_ENABLED=0 go build -trimpath \
      -ldflags "-s -w -X dockcis/agent/internal/buildinfo.Version=${VERSION}" \
      -o /out/dockcis-agent ./cmd/dockcis-agent

FROM alpine:3.22
RUN addgroup -S -g 10001 agent && adduser -S -u 10001 -G agent agent
COPY --from=build /out/dockcis-agent /usr/local/bin/dockcis-agent
# Образ запускается от непривилегированного пользователя; доступ к сокету
# Docker в docker-compose.yml выдаётся явно (см. обоснование исключения 5.32).
USER agent
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8081/healthz || exit 1
ENTRYPOINT ["dockcis-agent"]
CMD ["serve", "--listen", "0.0.0.0:8081"]
