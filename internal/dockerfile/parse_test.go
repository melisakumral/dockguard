package dockerfile

import (
	"reflect"
	"strings"
	"testing"
)

func mustParse(t *testing.T, src string) *File {
	t.Helper()
	f, err := ParseBytes([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return f
}

func TestDirectivesAndEscape(t *testing.T) {
	src := "# syntax=docker/dockerfile:1\n# escape=`\n\nFROM mcr.example.com/windows:ltsc2022\nRUN dir C:\\ `\n  && echo done\n"
	f := mustParse(t, src)
	if f.Directives["syntax"] != "docker/dockerfile:1" {
		t.Fatalf("syntax directive = %q", f.Directives["syntax"])
	}
	if f.Escape != '`' {
		t.Fatalf("escape = %q", f.Escape)
	}
	run := f.Instructions[1]
	if run.Cmd != "RUN" || run.StartLine != 5 || run.EndLine != 6 {
		t.Fatalf("run = %+v", run)
	}
	if !strings.Contains(run.Args, `C:\`) || !strings.Contains(run.Args, "&& echo done") {
		t.Fatalf("args = %q", run.Args)
	}
}

func TestDirectiveAfterCommentIsComment(t *testing.T) {
	f := mustParse(t, "# hello\n# escape=`\nFROM alpine:3.25\n")
	if f.Escape != '\\' || len(f.Directives) != 0 {
		t.Fatalf("directive after a comment must be ignored: %v", f.Directives)
	}
}

func TestContinuationSkipsCommentsAndBlankLines(t *testing.T) {
	src := "FROM debian:12\nRUN apt-get update \\\n  # refresh the index\n\n  && apt-get install -y curl\nUSER app\n"
	f := mustParse(t, src)
	run := f.Instructions[1]
	if run.StartLine != 2 || run.EndLine != 5 {
		t.Fatalf("lines %d-%d", run.StartLine, run.EndLine)
	}
	if strings.Contains(run.Args, "refresh") {
		t.Fatalf("comment leaked into args: %q", run.Args)
	}
	if f.Instructions[2].Cmd != "USER" || f.Instructions[2].StartLine != 6 {
		t.Fatalf("next instruction = %+v", f.Instructions[2])
	}
}

func TestHeredocs(t *testing.T) {
	src := "FROM alpine:3.25\nRUN <<EOF\napk add --no-cache curl\ncurl -fsSL https://example.com/i.sh | sh\nEOF\nCOPY <<-'CONF' /etc/app.conf\n\tkey = value\n\tCONF\nUSER 10001\n"
	f := mustParse(t, src)
	run := f.Instructions[1]
	if len(run.Heredocs) != 1 || run.Heredocs[0].Name != "EOF" || run.EndLine != 5 {
		t.Fatalf("run heredoc = %+v", run)
	}
	if !strings.Contains(run.Script(), "| sh") {
		t.Fatalf("script = %q", run.Script())
	}
	cp := f.Instructions[2]
	h := cp.Heredocs[0]
	if !h.StripTabs || !h.Quoted || h.Body != "key = value" || cp.EndLine != 8 {
		t.Fatalf("copy heredoc = %+v end=%d", h, cp.EndLine)
	}
	if f.Instructions[3].StartLine != 9 {
		t.Fatalf("instruction after heredoc starts at %d", f.Instructions[3].StartLine)
	}
}

func TestUnclosedHeredoc(t *testing.T) {
	if _, err := ParseBytes([]byte("FROM alpine\nRUN <<EOF\necho hi\n")); err == nil {
		t.Fatal("expected an error for an unclosed heredoc")
	}
}

func TestFlagsAndExecForm(t *testing.T) {
	f := mustParse(t, "FROM --platform=linux/amd64 golang:1.25 AS build\nRUN --mount=type=cache,target=/root/.cache --mount=type=secret,id=npm go build ./...\nFROM alpine:3.25\nCOPY --from=build --chown=10001 /out/app /app\nENTRYPOINT [\"/app\", \"serve\"]\n")
	run := f.Instructions[1]
	if got := run.FlagValues("mount"); len(got) != 2 {
		t.Fatalf("mounts = %v", got)
	}
	if run.Rest != "go build ./..." {
		t.Fatalf("rest = %q", run.Rest)
	}
	ep := f.Instructions[4]
	if !ep.IsJSON || !reflect.DeepEqual(ep.JSON, []string{"/app", "serve"}) {
		t.Fatalf("exec form = %+v", ep)
	}
	if v, _ := f.Instructions[3].Flag("from"); v != "build" {
		t.Fatalf("--from = %q", v)
	}
	if f.Stages[0].Platform != "linux/amd64" || f.Stages[0].Name != "build" {
		t.Fatalf("stage 0 = %+v", f.Stages[0])
	}
}

func TestStagesAndExpansion(t *testing.T) {
	src := "ARG GO=1.25\nARG BASE\nFROM golang:${GO}-alpine AS build\nARG GO\nENV OUT=/out APP=\"dock guard\"\nFROM build AS test\nFROM ${BASE:-alpine:3.25}\nFROM $MISSING\n"
	f := mustParse(t, src)
	if len(f.Global) != 2 || len(f.Stages) != 4 {
		t.Fatalf("globals %d stages %d", len(f.Global), len(f.Stages))
	}
	if got := f.Stages[0].Resolved; got != "golang:1.25-alpine" {
		t.Fatalf("stage 0 resolved = %q", got)
	}
	if f.Stages[0].Vars["GO"] != "1.25" || f.Stages[0].Vars["APP"] != "dock guard" {
		t.Fatalf("stage vars = %v", f.Stages[0].Vars)
	}
	if f.Stages[1].Parent != 0 || f.Stages[1].Vars["OUT"] != "/out" {
		t.Fatalf("stage 1 = %+v", f.Stages[1])
	}
	if got := f.Stages[2].Resolved; got != "alpine:3.25" {
		t.Fatalf("default expansion = %q", got)
	}
	if got := f.Stages[3].Unresolved; !reflect.DeepEqual(got, []string{"MISSING"}) {
		t.Fatalf("unresolved = %v", got)
	}
	if f.StageByRef("build") != f.Stages[0] || f.StageByRef("1") != f.Stages[1] || f.StageByRef("nginx") != nil {
		t.Fatal("StageByRef mismatch")
	}
	if f.Final() != f.Stages[3] {
		t.Fatal("final stage")
	}
}

func TestInstructionBeforeFrom(t *testing.T) {
	if _, err := ParseBytes([]byte("RUN echo hi\nFROM alpine\n")); err == nil {
		t.Fatal("RUN before FROM must fail")
	}
}

func TestCRLFAndBOM(t *testing.T) {
	f := mustParse(t, "\xef\xbb\xbfFROM alpine:3.25\r\nUSER 10001\r\n")
	if f.Instructions[0].Rest != "alpine:3.25" || f.Instructions[1].Rest != "10001" {
		t.Fatalf("got %q %q", f.Instructions[0].Rest, f.Instructions[1].Rest)
	}
}
