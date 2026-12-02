# Намеренно небезопасный образ для демонстрации сканера.
FROM ubuntu:20.04
ENV DB_PASSWORD=Qwerty123 \
    APP_ENV=production
RUN apt-get update
ADD site.tar.gz /srv/
EXPOSE 22 8000
WORKDIR /srv/site
CMD ["sh", "-c", "while true; do sleep 3600; done"]
