# Architecture

dockguard is a single static binary built from the Go standard library. It
never talks to a Docker daemon or a registry: every check works on the text
of the files it is given.

```mermaid
flowchart LR
    A[Dockerfile] --> P1[internal/dockerfile<br/>directives, continuations,<br/>heredocs, stages, ARG/ENV]
    B[compose YAML / JSON] --> P2[internal/compose<br/>YAML subset parser,<br/>JSON with line numbers]
    P1 --> R[internal/rules<br/>34 rules, redaction,<br/>0-100 score]
    P2 --> R
    R --> S[internal/scan<br/>detect type, expand dirs]
    S --> O[internal/report<br/>table, json, markdown, SARIF 2.1.0]
    R --> F[internal/fix<br/>edit passes, hints, diff]
    S --> W[internal/server<br/>JSON API, SSE, token guard,<br/>embedded UI]
```

## Packages

| Package | Role |
|---|---|
| `internal/dockerfile` | Splits a Dockerfile into instructions. Handles parser directives (`syntax`, `escape`, `check`), the escape character for line continuations (comment and blank lines inside a continuation are dropped, as BuildKit does), heredocs (`<<EOF`, `<<-EOF`, quoted names, several per line), leading `--flags`, exec form, multi-stage builds with stage references, and `$VAR` / `${VAR:-default}` expansion from global and stage ARG/ENV values. |
| `internal/compose` | A small indentation-based YAML reader for the subset compose files use, plus a JSON reader built on `encoding/json` tokens so findings keep their line numbers. Maps the tree onto a typed `Service` (image, ports, privileged, cap_add, cap_drop, network_mode, pid, ipc, userns_mode, environment, volumes, user, read_only, security_opt). |
| `internal/rules` | The rule catalog, the Dockerfile and compose checks, secret detection and redaction, and the score. A Dockerfile finding may carry an `Edit` (replace or insert physical lines) that the fixer applies. |
| `internal/fix` | Applies non-overlapping edits bottom-up, re-parses and re-checks, and repeats until nothing is left to fix (at most eight passes). Remaining findings get a `# dockguard DGxxx:` hint comment above the instruction. A hint is never added twice, so running `fix` on its own output changes nothing. Also renders unified diffs. |
| `internal/scan` | Decides whether a path is a Dockerfile or a compose file (name first, then content), expands directories, and runs the matching rules. |
| `internal/report` | Table, JSON, Markdown and SARIF 2.1.0 writers. SARIF results carry `security-severity` so GitHub code scanning ranks them. |
| `internal/server` | Dashboard server: embedded UI (`//go:embed ui`), `/api/state`, `/api/events` (server-sent events), `/healthz`, a constant-time token guard and a file poller that re-lints on change. |

## Scoring

Every finding costs its severity weight: critical 30, high 15, medium 8,
low 3, info 0. The second and later findings of one rule cost half, and one
rule never costs more than twice its weight, so a single sloppy habit cannot
drown everything else. The score is `100 - cost`, floored at 0. Grades: A
from 90, B from 75, C from 60, D from 40, F below.

## YAML subset

The compose reader supports block mappings and sequences (including a list
written at its key's column), `- key: value` items, one-line flow collections
(`[a, b]`, `{k: v}`), plain, single- and double-quoted scalars, `|` and `>`
block scalars, comments, anchors, aliases and `<<` merge keys. It reads the
first document of a stream. It does not support multi-line flow
collections, complex keys (`? key`), tags beyond ignoring them, or tabs for
indentation; such input is rejected with a line number rather than misread.

## Dashboard data flow

```
files on disk --poll 2s--> BuildState --> State (JSON) --GET /api/state--> app.js
                                   \--version++--> SSE "state" event --> app.js refetches
```

The state includes, per Dockerfile, every instruction as a layer (with the
worst severity found on it) and a redacted diff of what `fix` would change;
per compose file, the hardening posture of each service.
