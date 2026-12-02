# Образ, собранный по рекомендациям раздела 4 CIS Docker Benchmark.
FROM alpine:3.22
RUN apk add --no-cache busybox-extras \
 && addgroup -S -g 10001 app && adduser -S -u 10001 -G app app
COPY --chown=app:app www/ /srv/www/
USER app
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/ || exit 1
CMD ["busybox-extras", "httpd", "-f", "-p", "8080", "-h", "/srv/www"]
