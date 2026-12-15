# Contributing

Thanks for taking the time to improve dockguard.

## Development

dockguard uses only the Go standard library. You need Go 1.25 or newer and,
for linting, golangci-lint v2. Docker is not needed.

```sh
make fmt vet lint test   # or the individual go commands
make selflint            # the repository's own Dockerfile must score 100
make demo                # dashboard over testdata/, token "demo"
```

The dashboard lives in `internal/server/ui` as plain HTML, CSS and
JavaScript. There is no build step: edit, rebuild the binary, reload.

## Adding a rule

1. Add the rule to `internal/rules/catalog.go` with the next free ID
   (`DG1xx` for Dockerfiles, `DG2xx` for compose files). IDs never change.
2. Implement the check in `internal/rules/dockerfile.go` or `compose.go`.
   If the problem can be repaired mechanically, attach an `Edit` and set the
   rule's `Fix` to `auto`; the fixer re-checks after every pass, so an edit
   must make its own finding disappear.
3. Add a test for a file that triggers the rule and one that must not.
4. Put an example in `testdata/bad/` if it fits there. Demo secrets must be
   obviously fake (`fake-demo-password-not-real`), never real-looking tokens.

## Guidelines

- Keep commits small and focused; use Conventional Commit messages
  (`feat(rules): ...`, `fix(compose): ...`, `test(fix): ...`).
- Add a test with every behaviour change.
- Do not add third-party dependencies.
