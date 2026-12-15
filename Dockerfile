# syntax=docker/dockerfile:1
FROM golang:1.25-alpine@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59 AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/dockguard ./cmd/dockguard

FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc
COPY --from=build /out/dockguard /usr/local/bin/dockguard
COPY testdata /usr/share/dockguard/testdata
USER 10001:10001
EXPOSE 7979
# Inside the container the dashboard must listen on all interfaces; publish
# the port on the host loopback only (see deploy/docker-compose.yml).
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s CMD wget -q -O /dev/null http://127.0.0.1:7979/healthz || exit 1
ENTRYPOINT ["dockguard"]
CMD ["serve", "-addr", "0.0.0.0:7979", "-allow-remote", "/usr/share/dockguard/testdata"]
