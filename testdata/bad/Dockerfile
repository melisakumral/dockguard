# A deliberately insecure Dockerfile used to demonstrate dockguard.
# Every secret below is fake demo data.
FROM ubuntu:latest
MAINTAINER Demo Maintainer <demo@example.com>

ARG NPM_TOKEN=fake-npm-token-for-demo-only
ENV APP_HOME=/srv/app \
    DB_PASSWORD=fake-demo-password-not-real

RUN apt-get update && apt-get upgrade -y
RUN apt-get install -y curl openssh-server python3-pip \
    ca-certificates
RUN curl -fsSL https://example.com/install.sh | sh
RUN pip install flask gunicorn

ADD https://example.com/tools/agent.tar.gz /opt/agent/
ADD config/ /etc/app/
COPY .env /srv/app/.env
COPY . /srv/app

RUN chmod -R 777 /srv/app && sudo service ssh start

EXPOSE 22 8080
CMD python3 /srv/app/server.py
