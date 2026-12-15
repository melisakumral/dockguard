# Security policy

## Supported versions

Only the latest release receives fixes.

## Reporting a vulnerability

Please open a private security advisory on GitHub
(Security tab, "Report a vulnerability") instead of a public issue. Include
the version, the steps to reproduce and the impact you observed. You will get
a reply within a week.

## Design notes

- dockguard is a static, defensive tool. It never runs Docker, pulls images,
  builds containers or contacts a registry; it only reads the files it is
  given.
- Values that look like credentials are masked (`****`) in findings,
  every report format, SARIF and the dashboard. The suggested diff masks them
  on both sides.
- `dockguard fix` never overwrites its input unless `-in-place` is given, and
  then it writes a backup first. `-w` refuses to replace an existing file
  without `-force`.
- `dockguard serve` listens on 127.0.0.1 by default and refuses any other
  address unless `-allow-remote` is given. Every API request needs the access
  token (header `X-Dockguard-Token`, `Authorization: Bearer`, or the `token`
  query parameter used by the event stream). Tokens are compared in constant
  time; a random 128-bit token is created when none is given.
- The dashboard is read-only. Responses carry `Cache-Control: no-cache`, a
  restrictive Content-Security-Policy and `X-Frame-Options: DENY`.
- The container image runs as UID 10001 and the demo compose file publishes
  the dashboard on the host loopback only; both pass dockguard's own rules
  with a score of 100.
