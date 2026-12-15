<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/wordmark-dark.svg">
    <img src="docs/assets/wordmark-light.svg" alt="dockguard" width="360">
  </picture>
</p>

<p align="center">Find security mistakes in Dockerfiles and docker-compose files, score them from 0 to 100, and get a corrected file back.</p>

<p align="center">
  <a href="https://github.com/melisakumral/dockguard/actions/workflows/ci.yml"><img src="https://github.com/melisakumral/dockguard/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/melisakumral/dockguard/actions/workflows/codeql.yml"><img src="https://github.com/melisakumral/dockguard/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <img src="https://img.shields.io/badge/go-1.25-00ADD8" alt="Go 1.25">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
</p>

## What it does

Docker puts a program in a portable box so it runs the same everywhere; the
Dockerfile is the recipe for that box. Small mistakes in the recipe, such as
running everything as root or leaving a password inside, become real
security holes. dockguard reads the recipe, finds those mistakes and
proposes the fixed version.

It is a static, defensive tool. It never runs Docker, pulls an image or
contacts a registry: it parses the files and applies 34 rules. 20 rules
cover Dockerfiles (root user, `:latest` or untagged base images, missing
digests, sensitive `EXPOSE` ports such as 22, secrets in `ENV`/`ARG`, `ADD`
from a URL, `curl | sh`, APT/APK/pip caches left in layers, a missing
`HEALTHCHECK`, `sudo`, `chmod 777`, shell-form `CMD`, copied private keys and
`.env` files, and more). 14 rules cover compose services (`privileged`,
dangerous `cap_add`, host network/PID/IPC namespaces, the Docker socket and
other host mounts, published database and SSH ports, plain-text secrets in
`environment`, missing `user`, `read_only`, `cap_drop: [ALL]` and
`no-new-privileges`, disabled seccomp/AppArmor).

Each finding comes with a corrected line. `dockguard fix` applies the safe
repairs automatically (pin a known base image, insert `USER 10001:10001`,
strip a hardcoded secret, add `--no-install-recommends` and
`rm -rf /var/lib/apt/lists/*`, convert `CMD` to exec form, `ADD` to `COPY`,
...) and leaves a `# dockguard DGxxx:` hint above whatever needs a human.
Output is available as a table, JSON, Markdown or SARIF 2.1.0 for GitHub
code scanning, and `dockguard serve` opens a local dashboard that re-lints on
every save.

## Architecture

```mermaid
flowchart LR
    D[Dockerfile] --> DP[dockerfile parser]
    C[compose YAML / JSON] --> CP[YAML subset + JSON reader]
    DP --> R[rules + score]
    CP --> R
    R --> REP[table / json / markdown / SARIF]
    R --> FIX[fix: edit passes + hints]
    R --> SRV[serve: API + SSE + embedded UI]
```

See [docs/architecture.md](docs/architecture.md) for the packages, the
scoring formula and the YAML subset.

## Screenshots

The dashboard is served by the binary itself (`dockguard serve testdata`).

| Overview | Layer stack |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Layer stack](docs/screenshots/layers.png) |
| **Findings** | **Compose services** |
| ![Findings](docs/screenshots/findings.png) | ![Compose services](docs/screenshots/compose.png) |
| **Rules** | **About** |
| ![Rules](docs/screenshots/rules.png) | ![About](docs/screenshots/about.png) |

The layer stack draws every Dockerfile instruction as a container block on a
deck, base image at the bottom. Layers with a finding get a red crack and a
severity tag; clicking one shows its findings and the suggested fix.

## Install

```sh
go install github.com/melisakumral/dockguard/cmd/dockguard@latest
```

or download a binary from the [releases](https://github.com/melisakumral/dockguard/releases)
page (Linux, macOS and Windows, amd64 and arm64, with `checksums.txt`).

## Usage

### lint

```sh
dockguard lint Dockerfile
dockguard lint docker-compose.yml compose.json
dockguard lint .                      # every Dockerfile* and compose file below .
cat Dockerfile | dockguard lint -     # standard input
```

```
testdata/bad/Dockerfile  [dockerfile]  score 0/100 (F)  18 findings
  SEVERITY  RULE   LINE  FINDING
  high      DG101  3     Container runs as root: no USER instruction: the container runs as root
                         fix: USER 10001:10001
  medium    DG102  3     Base image tag is not pinned: ubuntu uses :latest; builds are not reproducible
                         fix: FROM ubuntu:24.04
  critical  DG105  7     Secret hardcoded in ENV: ENV stores DB_PASSWORD in the image
                         fix: # pass DB_PASSWORD at run time: docker run -e DB_PASSWORD
  ...
```

| Flag | Default | Meaning |
|---|---|---|
| `-format` | `table` | `table`, `json`, `markdown` or `sarif` |
| `-o` | stdout | write the report to a file |
| `-type` | `auto` | force `dockerfile` or `compose` |
| `-fail-on` | `high` | exit 1 when a finding has this severity or worse; `none` disables |
| `-min-score` | `0` | exit 1 when any file scores lower |
| `-disable` | | comma-separated rule IDs or names, e.g. `DG103,missing-healthcheck` |

Exit status: `0` clean, `1` policy failure, `2` usage or parse error.

### fix

```sh
dockguard fix Dockerfile                      # corrected file on stdout
dockguard fix -diff Dockerfile                # unified diff
dockguard fix -w Dockerfile.fixed Dockerfile  # new file; the input is never touched
dockguard fix -in-place Dockerfile            # overwrite, keeping Dockerfile.bak
```

`-w` refuses to write over the input and over an existing file unless
`-force` is given. `-in-place` must be asked for explicitly and always writes
the backup first (`-backup-suffix` changes `.bak`); it refuses to replace an
existing backup without `-force`. `-no-hints` drops the hint comments.
Running `fix` on its own output changes nothing.

```diff
-FROM ubuntu:latest
-MAINTAINER Demo Maintainer <demo@example.com>
+# dockguard DG103: Base image is not pinned by digest -> FROM ubuntu:24.04@sha256:<digest>
+FROM ubuntu:24.04
+LABEL org.opencontainers.image.authors="Demo Maintainer <demo@example.com>"
...
-RUN apt-get install -y curl openssh-server python3-pip \
-    ca-certificates
+RUN apt-get install --no-install-recommends -y curl openssh-server python3-pip \
+    ca-certificates \
+    && rm -rf /var/lib/apt/lists/*
...
+USER 10001:10001
-EXPOSE 22 8080
-CMD python3 /srv/app/server.py
+EXPOSE 8080
+CMD ["python3", "/srv/app/server.py"]
```

`fix` rewrites Dockerfiles only. Compose findings carry their suggested
change in the `lint` output (`suggest: read_only: true`).

### rules

```sh
dockguard rules                       # the catalog
dockguard rules -target compose -format markdown
dockguard rules pipe-to-shell         # explain one rule (ID or name)
```

### serve

```sh
dockguard serve testdata
# dockguard dashboard: http://127.0.0.1:7979/?token=3f9c...#/overview
```

Pages: Overview, Layer stack, Findings (with the redacted fix diff), Compose
services, Rules, About. The files are polled every two seconds and the page
updates over server-sent events. `-token` (or `DOCKGUARD_TOKEN`) sets the
access token; otherwise a random one is printed.

### CI and GitHub code scanning

```yaml
- run: go run github.com/melisakumral/dockguard/cmd/dockguard@latest lint -format sarif -o dockguard.sarif -fail-on none .
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: dockguard.sarif
    category: dockguard
```

This repository lints its own `Dockerfile` and `deploy/docker-compose.yml`
in CI with `-fail-on info -min-score 100`; both score 100.

### Container

```sh
DOCKGUARD_TOKEN=change-me docker compose -f deploy/docker-compose.yml up --build
# http://127.0.0.1:7979/?token=change-me
```

The image runs as UID 10001 with a read-only root filesystem, all
capabilities dropped and the port published on the host loopback only.

## Limits

- The YAML reader covers the compose subset described in
  [docs/architecture.md](docs/architecture.md#yaml-subset): block maps and
  lists, one-line flow collections, quoted and block scalars, anchors,
  aliases and merge keys. Multi-line flow collections, `?` complex keys and
  tab indentation are rejected with a line number. JSON compose files are
  fully supported.
- ARG/ENV expansion handles `$VAR`, `${VAR}`, `${VAR:-x}`, `${VAR-x}`,
  `${VAR:+x}` and `${VAR+x}`. A base image that depends on an unset build
  argument is not judged.
- The suggested tags for `:latest` images (`alpine:3.25`, `node:24-alpine`,
  ...) are a starting point for a short list of common images; other images
  get a manual hint.
- Static analysis cannot see the base image's own `USER` or what a script
  downloaded at build time does.

## Security note

dockguard is defensive and read-only. Values that look like credentials are
masked as `****` in findings, every report format, SARIF and the dashboard.
The dashboard binds to 127.0.0.1 and refuses other addresses unless
`-allow-remote` is passed, requires a token compared in constant time, and
sends `Cache-Control: no-cache`, a strict Content-Security-Policy and
`X-Frame-Options: DENY`. All secrets in `testdata/` are fake demo values and
all hostnames use example.com. See [SECURITY.md](SECURITY.md).

## License

MIT, Copyright (c) 2026 Melisa. See [LICENSE](LICENSE).
