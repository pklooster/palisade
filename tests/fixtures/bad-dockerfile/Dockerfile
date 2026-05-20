FROM ubuntu:latest

ENV DATABASE_PASSWORD=hunter2

ADD https://example.com/bin/installer.sh /tmp/installer.sh
RUN sh /tmp/installer.sh

RUN apt-get update && apt-get install -y curl wget python3

RUN curl https://get.example.io/install | sh

USER root

CMD ["/app/server"]
