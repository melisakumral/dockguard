package rules

import (
	"strings"
	"testing"

	"github.com/melisakumral/dockguard/internal/dockerfile"
)

func checkDF(t *testing.T, src string) []Finding {
	t.Helper()
	f, err := dockerfile.ParseBytes([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return CheckDockerfile(f, Options{})
}

func ids(fs []Finding) map[string]int {
	out := map[string]int{}
	for _, f := range fs {
		out[f.RuleID]++
	}
	return out
}

func find(fs []Finding, id string) *Finding {
	for i := range fs {
		if fs[i].RuleID == id {
			return &fs[i]
		}
	}
	return nil
}

func TestBadDockerfileFindsEveryClass(t *testing.T) {
	f, err := dockerfile.ParseFile("../../testdata/bad/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	fs := CheckDockerfile(f, Options{})
	got := ids(fs)
	for _, id := range []string{"DG101", "DG102", "DG104", "DG105", "DG106", "DG107", "DG108", "DG109",
		"DG110", "DG111", "DG113", "DG114", "DG115", "DG116", "DG117", "DG118", "DG119", "DG120"} {
		if got[id] == 0 {
			t.Errorf("missing %s; got %v", id, got)
		}
	}
	if s := Score(fs); s != 0 {
		t.Errorf("score = %d, want 0 for the kitchen-sink file", s)
	}
	for _, fd := range fs {
		if strings.Contains(fd.Evidence, "fake-demo-password") || strings.Contains(fd.Evidence, "fake-npm-token") {
			t.Errorf("%s evidence leaks a secret: %q", fd.RuleID, fd.Evidence)
		}
		if fd.File == "" || fd.Line == 0 {
			t.Errorf("%s lacks a location", fd.RuleID)
		}
	}
}

func TestGoodDockerfileIsClean(t *testing.T) {
	f, err := dockerfile.ParseFile("../../testdata/good/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if fs := CheckDockerfile(f, Options{}); len(fs) != 0 {
		t.Fatalf("good Dockerfile has findings: %+v", fs)
	}
}

func TestRootUser(t *testing.T) {
	fs := checkDF(t, "FROM alpine:3.25@sha256:a\nRUN echo hi\nCMD [\"sh\"]\n")
	fd := find(fs, "DG101")
	if fd == nil || fd.Edit == nil || fd.Edit.Start != 3 || fd.Edit.End != 2 {
		t.Fatalf("expected an insertion before CMD, got %+v", fd)
	}
	fs = checkDF(t, "FROM alpine:3.25@sha256:a\nUSER app\nRUN x\nUSER 0:0\n")
	if fd := find(fs, "DG101"); fd == nil || fd.Line != 4 || fd.Edit.Lines[0] != "USER "+FixedUser {
		t.Fatalf("USER 0 must be replaced: %+v", fd)
	}
	fs = checkDF(t, "FROM alpine:3.25@sha256:a AS base\nUSER app\nFROM base\nHEALTHCHECK NONE\n")
	if find(fs, "DG101") != nil {
		t.Fatal("USER inherited from the parent stage must count")
	}
	fs = checkDF(t, "FROM alpine:3.25@sha256:a AS b\nFROM b\nARG U=root\nUSER ${U}\n")
	if find(fs, "DG101") == nil {
		t.Fatal("USER expanded to root must be flagged")
	}
}

func TestImagePinning(t *testing.T) {
	fs := checkDF(t, "FROM node\nFROM python:latest AS py\nFROM example.com/team/app\nFROM debian:13-slim\nFROM scratch\nFROM py\n")
	var n102, n103 int
	for _, f := range fs {
		switch f.RuleID {
		case "DG102":
			n102++
		case "DG103":
			n103++
		}
	}
	if n102 != 3 || n103 != 1 {
		t.Fatalf("DG102=%d DG103=%d: %+v", n102, n103, fs)
	}
	if fd := find(fs, "DG102"); fd.Edit == nil || fd.Edit.Lines[0] != "FROM node:24-alpine" {
		t.Fatalf("known image fix = %+v", fd.Edit)
	}
	for _, f := range fs {
		if f.RuleID == "DG102" && strings.Contains(f.Evidence, "example.com") && f.Edit != nil {
			t.Fatal("an unknown image cannot be auto-pinned")
		}
	}
	if find(checkDF(t, "ARG B\nFROM $B\n"), "DG102") != nil {
		t.Fatal("an unresolved image must not be judged")
	}
}

func TestSecrets(t *testing.T) {
	fs := checkDF(t, "FROM a:1@sha256:x\nENV A=1 API_KEY=fake-key-123 KEY_FILE=/run/secrets/k\nARG GITHUB_TOKEN\nARG DB_PASSWORD=${DB_PASSWORD}\n")
	env := find(fs, "DG105")
	if env == nil || env.Edit == nil {
		t.Fatalf("ENV secret: %+v", env)
	}
	joined := strings.Join(env.Edit.Lines, "\n")
	if strings.Contains(joined, "fake-key-123") || !strings.Contains(joined, "ENV A=1 KEY_FILE=/run/secrets/k") {
		t.Fatalf("fixed ENV = %q", joined)
	}
	arg := find(fs, "DG106")
	if arg == nil || arg.Severity != Medium || arg.Line != 3 {
		t.Fatalf("bare secret ARG: %+v", arg)
	}
	if ids(fs)["DG106"] != 1 {
		t.Fatal("ARG referencing a variable is not a hardcoded secret")
	}
	if find(checkDF(t, "FROM a:1@sha256:x\nENV GREETING hello world\n"), "DG105") != nil {
		t.Fatal("false positive")
	}
	if find(checkDF(t, "FROM a:1@sha256:x\nENV DATABASE_URL=postgres://app:fake-pass@db.example.com/app\n"), "DG105") == nil {
		t.Fatal("credentials in a URL must be found")
	}
}

func TestExposeAndAdd(t *testing.T) {
	fs := checkDF(t, "FROM a:1@sha256:x\nEXPOSE 22/tcp 80\nEXPOSE 5900-5910\nADD app.tar.gz /opt/\nADD --checksum=sha256:abc https://example.com/f /f\nADD [\"src\", \"/dst\"]\n")
	e := find(fs, "DG104")
	if e == nil || e.Edit.Lines[0] != "EXPOSE 80" {
		t.Fatalf("expose fix = %+v", e)
	}
	if ids(fs)["DG104"] != 2 {
		t.Fatal("port range containing VNC")
	}
	if ids(fs)["DG107"] != 0 {
		t.Fatal("ADD with --checksum is fine")
	}
	if fd := find(fs, "DG108"); fd == nil || fd.Line != 6 || fd.Edit.Lines[0] != `COPY ["src", "/dst"]` {
		t.Fatalf("ADD archive is fine, ADD local file is not: %+v", fd)
	}
}

func TestRunChecks(t *testing.T) {
	cases := map[string]string{
		"RUN wget -qO- https://example.com/x | bash":           "DG109",
		"RUN sh -c \"$(curl -fsSL https://example.com/x)\"":    "DG109",
		"RUN curl -sL https://example.com/x | sudo -E python3": "DG109",
		"RUN apk add git":               "DG112",
		"RUN pip3 install -U requests":  "DG113",
		"RUN chmod o+w /data":           "DG116",
		"RUN chmod 0666 /data/file":     "DG116",
		"RUN apt-get -y dist-upgrade":   "DG119",
		"RUN make && sudo make install": "DG115",
		"RUN apt-get update && apt-get install -y --no-install-recommends git": "DG110",
	}
	for line, id := range cases {
		fs := checkDF(t, "FROM a:1@sha256:x\n"+line+"\n")
		if find(fs, id) == nil {
			t.Errorf("%q: missing %s (got %v)", line, id, ids(fs))
		}
	}
	clean := []string{
		"RUN curl -fsSLo /tmp/i.sh https://example.com/i.sh && sha256sum -c sums",
		"RUN apk add --no-cache git",
		"RUN chmod 1777 /tmp && chmod 755 /app",
		"RUN --mount=type=cache,target=/var/cache/apt --mount=type=cache,target=/var/lib/apt apt-get update && apt-get install -y --no-install-recommends git",
		"RUN pip install --no-cache-dir flask",
	}
	for _, line := range clean {
		fs := checkDF(t, "FROM a:1@sha256:x\nUSER 1\nHEALTHCHECK NONE\n"+line+"\n")
		if len(fs) != 0 {
			t.Errorf("%q: unexpected %v", line, ids(fs))
		}
	}
}

func TestAptFixKeepsContinuations(t *testing.T) {
	fs := checkDF(t, "FROM a:1@sha256:x\nRUN apt-get update \\\n    && apt-get install -y git\n")
	fd := find(fs, "DG110")
	want := []string{"RUN apt-get update \\", "    && apt-get install -y git \\", "    && rm -rf /var/lib/apt/lists/*"}
	if fd == nil || strings.Join(fd.Edit.Lines, "|") != strings.Join(want, "|") {
		t.Fatalf("edit = %+v", fd)
	}
	rec := find(fs, "DG111")
	if rec == nil || rec.Edit.Lines[1] != "    && apt-get install --no-install-recommends -y git" {
		t.Fatalf("recommends edit = %+v", rec)
	}
}

func TestShellForm(t *testing.T) {
	fs := checkDF(t, "FROM a:1@sha256:x\nCMD old\nCMD node server.js --port 8080\nENTRYPOINT exec app \"$@\"\n")
	if ids(fs)["DG117"] != 2 {
		t.Fatalf("only the effective CMD and the ENTRYPOINT count: %v", ids(fs))
	}
	fd := find(fs, "DG117")
	if fd.Line != 3 || fd.Edit.Lines[0] != `CMD ["node", "server.js", "--port", "8080"]` {
		t.Fatalf("cmd fix = %+v", fd.Edit)
	}
	for _, f := range fs {
		if f.RuleID == "DG117" && f.Line == 4 && f.Edit != nil {
			t.Fatal("a command with shell syntax cannot be converted automatically")
		}
	}
}

func TestHealthcheckAndMaintainer(t *testing.T) {
	fs := checkDF(t, "FROM a:1@sha256:x AS base\nHEALTHCHECK CMD true\nFROM base\nMAINTAINER Demo\n")
	if find(fs, "DG114") != nil {
		t.Fatal("HEALTHCHECK inherited from the parent stage")
	}
	if fd := find(fs, "DG118"); fd == nil || fd.Edit.Lines[0] != `LABEL org.opencontainers.image.authors="Demo"` {
		t.Fatalf("maintainer = %+v", fd)
	}
}

func TestDisabledRules(t *testing.T) {
	f, _ := dockerfile.ParseBytes([]byte("FROM alpine\n"))
	fs := CheckDockerfile(f, Options{Disabled: map[string]bool{"DG101": true, "DG102": true, "DG114": true}})
	if len(fs) != 0 {
		t.Fatalf("disabled rules still reported: %v", ids(fs))
	}
}
