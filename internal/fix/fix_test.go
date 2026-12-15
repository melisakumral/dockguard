package fix

import (
	"os"
	"strings"
	"testing"

	"github.com/melisakumral/dockguard/internal/rules"
)

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFixBadDockerfile(t *testing.T) {
	src := read(t, "../../testdata/bad/Dockerfile")
	res, err := Dockerfile(src, Options{Hints: true})
	if err != nil {
		t.Fatal(err)
	}
	out := res.Text()
	t.Log("\n" + out)
	if res.ScoreAfter <= res.ScoreBefore {
		t.Fatalf("score %d -> %d", res.ScoreBefore, res.ScoreAfter)
	}
	for _, want := range []string{
		"FROM ubuntu:24.04",
		"USER 10001:10001",
		`LABEL org.opencontainers.image.authors="Demo Maintainer <demo@example.com>"`,
		"apt-get install --no-install-recommends -y curl",
		"rm -rf /var/lib/apt/lists/*",
		"pip install --no-cache-dir flask",
		"COPY config/ /etc/app/",
		"EXPOSE 8080",
		`CMD ["python3", "/srv/app/server.py"]`,
		"ARG NPM_TOKEN\n",
		"ENV APP_HOME=/srv/app\n",
		"# dockguard DG109:",
		"# dockguard DG107:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("fixed file lacks %q", want)
		}
	}
	for _, leak := range []string{"fake-demo-password", "fake-npm-token", "EXPOSE 22", "MAINTAINER"} {
		if strings.Contains(out, leak) {
			t.Errorf("fixed file still contains %q", leak)
		}
	}
	applied := map[string]bool{}
	for _, f := range res.Applied {
		applied[f.RuleID] = true
	}
	for _, id := range []string{"DG101", "DG102", "DG104", "DG105", "DG106", "DG108", "DG110", "DG111", "DG113", "DG117", "DG118"} {
		if !applied[id] {
			t.Errorf("%s not applied", id)
		}
	}
	// USER goes after the last build step, before EXPOSE and CMD.
	if strings.Index(out, "USER 10001:10001") > strings.Index(out, "EXPOSE 8080") ||
		strings.Index(out, "USER 10001:10001") < strings.Index(out, "RUN chmod") {
		t.Error("USER placed in the wrong spot")
	}
}

func TestFixIsIdempotent(t *testing.T) {
	for _, path := range []string{"../../testdata/bad/Dockerfile", "../../testdata/bad/Dockerfile.multistage"} {
		first, err := Dockerfile(read(t, path), Options{Hints: true})
		if err != nil {
			t.Fatal(err)
		}
		second, err := Dockerfile([]byte(first.Text()), Options{Hints: true})
		if err != nil {
			t.Fatal(err)
		}
		if first.Text() != second.Text() {
			t.Errorf("%s: second fix changed the file:\n%s", path, Diff(first.Lines, second.Lines, "first", "second"))
		}
		if len(second.Applied) != 0 || len(second.Hinted) != 0 {
			t.Errorf("%s: second pass applied %d and hinted %d", path, len(second.Applied), len(second.Hinted))
		}
	}
}

func TestFixGoodDockerfileUnchanged(t *testing.T) {
	src := read(t, "../../testdata/good/Dockerfile")
	res, err := Dockerfile(src, Options{Hints: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed(strings.Split(string(src), "\n")) || res.ScoreBefore != 100 || res.ScoreAfter != 100 {
		t.Fatalf("good file changed or scored %d/%d", res.ScoreBefore, res.ScoreAfter)
	}
}

func TestFixMultistage(t *testing.T) {
	res, err := Dockerfile(read(t, "../../testdata/bad/Dockerfile.multistage"), Options{Hints: true})
	if err != nil {
		t.Fatal(err)
	}
	out := res.Text()
	for _, want := range []string{"FROM nginx:1.30-alpine", "RUN apk add --no-cache curl", "USER 10001:10001", "# dockguard DG102:", "FROM ${NODE} AS deps"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "USER root") {
		t.Error("USER root must be replaced")
	}
	if !strings.HasPrefix(out, "# syntax=docker/dockerfile:1\n") {
		t.Error("the parser directive must stay on the first line")
	}
}

func TestFixWithoutHints(t *testing.T) {
	res, err := Dockerfile([]byte("FROM alpine\nRUN curl -s https://example.com/x | sh\n"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Text(), HintPrefix) {
		t.Fatal("hints were not requested")
	}
	if len(res.Remaining) == 0 {
		t.Fatal("the pipe-to-shell finding remains")
	}
}

func TestApplyOverlap(t *testing.T) {
	lines := []string{"a", "b", "c", "d"}
	// Edits apply bottom-up; one that overlaps an applied edit is skipped
	// and left for the next pass.
	out, applied := Apply(lines, []rules.Edit{
		{Start: 2, End: 3, Lines: []string{"BC"}},   // overlaps "C": skipped
		{Start: 2, End: 1, Lines: []string{"pre"}},  // insertion before line 2
		{Start: 5, End: 4, Lines: []string{"tail"}}, // append
		{Start: 3, End: 3, Lines: []string{"C"}},
	})
	if got := strings.Join(out, ","); got != "a,pre,b,C,d,tail" {
		t.Fatalf("got %s (applied %v)", got, applied)
	}
	if len(applied) != 3 || applied[0] != 1 {
		t.Fatalf("applied = %v", applied)
	}
	out, _ = Apply(lines, []rules.Edit{{Start: 2, End: 3, Lines: []string{"BC"}}, {Start: 3, End: 2, Lines: []string{"x"}}})
	if got := strings.Join(out, ","); got != "a,b,x,c,d" {
		t.Fatalf("an insertion inside a later replacement blocks it: %s", got)
	}
}

func TestDiff(t *testing.T) {
	a := []string{"FROM alpine", "RUN x", "CMD y"}
	b := []string{"FROM alpine:3.25", "RUN x", "USER 1", "CMD y"}
	d := Diff(a, b, "Dockerfile", "Dockerfile.fixed")
	for _, want := range []string{"--- Dockerfile\n+++ Dockerfile.fixed\n", "@@ -1,3 +1,4 @@", "-FROM alpine\n", "+FROM alpine:3.25\n", "+USER 1\n", " RUN x\n"} {
		if !strings.Contains(d, want) {
			t.Errorf("diff lacks %q:\n%s", want, d)
		}
	}
	if Diff(a, append(a, ""), "x", "y") != "" {
		t.Fatal("a trailing blank line is not a change")
	}
}
