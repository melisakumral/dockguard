package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestUsageAndVersion(t *testing.T) {
	code, out, _ := runCLI(t)
	if code != 0 || !strings.Contains(out, "dockguard lint") || !strings.Contains(out, "dockguard serve") {
		t.Fatalf("usage: %d %s", code, out)
	}
	if code, out, _ := runCLI(t, "version"); code != 0 || !strings.HasPrefix(out, "dockguard ") {
		t.Fatalf("version: %d %q", code, out)
	}
	if code, _, _ := runCLI(t, "bogus"); code != 2 {
		t.Fatalf("unknown command exit %d", code)
	}
	if code, _, _ := runCLI(t, "lint", "-h"); code != 0 {
		t.Fatalf("-h exit %d", code)
	}
}

func TestLintExitCodes(t *testing.T) {
	code, out, _ := runCLI(t, "lint", "../../testdata/bad/Dockerfile")
	if code != 1 || !strings.Contains(out, "DG105") {
		t.Fatalf("bad file: exit %d\n%s", code, out)
	}
	if code, _, _ := runCLI(t, "lint", "-fail-on", "none", "../../testdata/bad/Dockerfile"); code != 0 {
		t.Fatalf("-fail-on none exit %d", code)
	}
	if code, _, _ := runCLI(t, "lint", "-fail-on", "info", "-min-score", "100", "../../testdata/good"); code != 0 {
		t.Fatalf("good directory exit %d", code)
	}
	code, _, errOut := runCLI(t, "lint", "-fail-on", "none", "-min-score", "50", "../../testdata/bad/Dockerfile")
	if code != 1 || !strings.Contains(errOut, "below -min-score") {
		t.Fatalf("-min-score exit %d %s", code, errOut)
	}
	for _, args := range [][]string{
		{"lint"},
		{"lint", "-format", "xml", "x"},
		{"lint", "-fail-on", "severe", "x"},
		{"lint", "-min-score", "101", "x"},
		{"lint", "-disable", "DG999", "x"},
		{"lint", "../../testdata/missing"},
	} {
		if code, _, _ := runCLI(t, args...); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	dir := t.TempDir()
	broken := filepath.Join(dir, "compose.yml")
	_ = os.WriteFile(broken, []byte("services:\n\tx: 1\n"), 0o600)
	if code, _, _ := runCLI(t, "lint", "-fail-on", "none", broken); code != 2 {
		t.Fatalf("parse error exit %d", code)
	}
}

func TestLintFormatsAndOutputFile(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "report.sarif")
	code, stdout, _ := runCLI(t, "lint", "-format", "sarif", "-o", out, "-fail-on", "none", "../../testdata/bad")
	if code != 0 || stdout != "" {
		t.Fatalf("exit %d, stdout %q", code, stdout)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var log map[string]any
	if err := json.Unmarshal(data, &log); err != nil || log["version"] != "2.1.0" {
		t.Fatalf("sarif: %v", err)
	}
	_, js, _ := runCLI(t, "lint", "-format", "json", "-fail-on", "none", "-disable", "DG114,root-user", "../../testdata/bad/Dockerfile")
	if strings.Contains(js, `"DG114"`) || strings.Contains(js, `"DG101"`) || !strings.Contains(js, `"DG105"`) {
		t.Fatal("-disable not honoured")
	}
	_, md, _ := runCLI(t, "lint", "-format", "markdown", "-fail-on", "none", "../../testdata/bad/compose.json")
	if !strings.Contains(md, "# dockguard report") {
		t.Fatal("markdown")
	}
}

func TestLintStdin(t *testing.T) {
	stdin = strings.NewReader("FROM alpine:3.25@sha256:abc\nUSER 10001\nHEALTHCHECK NONE\n")
	defer func() { stdin = os.Stdin }()
	code, out, _ := runCLI(t, "lint", "-fail-on", "info", "-")
	if code != 0 || !strings.Contains(out, "stdin") || !strings.Contains(out, "score 100/100") {
		t.Fatalf("stdin: %d\n%s", code, out)
	}
}

func TestFixStdoutAndDiff(t *testing.T) {
	code, out, errOut := runCLI(t, "fix", "../../testdata/bad/Dockerfile")
	if code != 0 || !strings.Contains(out, "USER 10001:10001") || !strings.Contains(errOut, "score 0 ->") {
		t.Fatalf("fix: %d %s\n%s", code, errOut, out)
	}
	code, out, _ = runCLI(t, "fix", "-diff", "../../testdata/bad/Dockerfile")
	if code != 0 || !strings.Contains(out, "+USER 10001:10001") || !strings.HasPrefix(out, "--- ") {
		t.Fatalf("diff: %d\n%s", code, out)
	}
	_, out, _ = runCLI(t, "fix", "-no-hints", "../../testdata/bad/Dockerfile")
	if strings.Contains(out, "# dockguard DG109") || !strings.Contains(out, "USER 10001:10001") {
		t.Fatal("-no-hints")
	}
}

func TestFixWriteAndInPlace(t *testing.T) {
	dir := t.TempDir()
	src, err := os.ReadFile("../../testdata/bad/Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(in, src, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "Dockerfile.fixed")
	if code, _, errOut := runCLI(t, "fix", "-w", out, in); code != 0 {
		t.Fatalf("-w: %d %s", code, errOut)
	}
	if got, _ := os.ReadFile(in); !bytes.Equal(got, src) {
		t.Fatal("-w changed the input")
	}
	if code, _, errOut := runCLI(t, "fix", "-w", out, in); code != 2 || !strings.Contains(errOut, "already exists") {
		t.Fatalf("-w over an existing file: %d %s", code, errOut)
	}
	if code, _, _ := runCLI(t, "fix", "-w", out, "-force", in); code != 0 {
		t.Fatal("-force")
	}
	if code, _, errOut := runCLI(t, "fix", "-w", in, in); code != 2 || !strings.Contains(errOut, "-in-place") {
		t.Fatalf("-w onto the input: %d %s", code, errOut)
	}
	if code, _, _ := runCLI(t, "fix", "-w", out, "-in-place", in); code != 2 {
		t.Fatal("-w with -in-place must fail")
	}

	if code, _, errOut := runCLI(t, "fix", "-in-place", in); code != 0 || !strings.Contains(errOut, "backup") {
		t.Fatalf("-in-place: %d %s", code, errOut)
	}
	if got, _ := os.ReadFile(in + ".bak"); !bytes.Equal(got, src) {
		t.Fatal("backup differs from the original")
	}
	fixed, _ := os.ReadFile(in)
	if !strings.Contains(string(fixed), "USER 10001:10001") {
		t.Fatal("in-place did not write the fix")
	}
	// The file is clean now; a second run writes nothing.
	if code, _, errOut := runCLI(t, "fix", "-in-place", in); code != 0 || !strings.Contains(errOut, "nothing written") {
		t.Fatalf("second -in-place: %d %s", code, errOut)
	}
	_ = os.WriteFile(in, src, 0o600)
	if code, _, errOut := runCLI(t, "fix", "-in-place", in); code != 2 || !strings.Contains(errOut, "backup") {
		t.Fatalf("existing backup must stop -in-place: %d %s", code, errOut)
	}
	if code, _, _ := runCLI(t, "fix", "-in-place", "-backup-suffix", ".orig", in); code != 0 {
		t.Fatal("custom suffix")
	}
	if _, err := os.Stat(in + ".orig"); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"fix"}, {"fix", "a", "b"}, {"fix", dir}, {"fix", "-in-place", "-"}} {
		if code, _, _ := runCLI(t, args...); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

func TestRulesCommand(t *testing.T) {
	code, out, _ := runCLI(t, "rules")
	if code != 0 || !strings.Contains(out, "DG101") || !strings.Contains(out, "DG214") {
		t.Fatalf("rules: %d", code)
	}
	_, out, _ = runCLI(t, "rules", "-target", "compose", "-format", "markdown")
	if strings.Contains(out, "DG101") || !strings.Contains(out, "DG201") {
		t.Fatal("-target compose")
	}
	_, out, _ = runCLI(t, "rules", "pipe-to-shell")
	if !strings.Contains(out, "DG109") || !strings.Contains(out, "Fix:") {
		t.Fatalf("explain: %s", out)
	}
	_, out, _ = runCLI(t, "rules", "-format", "json", "DG201")
	if !strings.Contains(out, `"privileged"`) {
		t.Fatal("json explain")
	}
	if code, _, _ := runCLI(t, "rules", "DG000"); code != 2 {
		t.Fatal("unknown rule")
	}
	if code, _, _ := runCLI(t, "rules", "-target", "helm"); code != 2 {
		t.Fatal("unknown target")
	}
}

func TestServe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	serveCtx = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	addrc := make(chan string, 1)
	serveListening = func(a string) { addrc <- a }
	defer func() { serveListening = func(string) {} }()

	var out bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run([]string{"serve", "-addr", "127.0.0.1:0", "-token", "demo", "../../testdata/bad"}, &out, io.Discard)
	}()
	var addr string
	select {
	case addr = <-addrc:
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	resp, err := http.Get("http://" + addr + "/api/state?token=demo")
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Files []json.RawMessage `json:"files"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || len(st.Files) != 4 {
		t.Fatalf("state: %d, %d files", resp.StatusCode, len(st.Files))
	}
	cancel()
	if code := <-done; code != 0 {
		t.Fatalf("serve exit %d", code)
	}
	if !strings.Contains(out.String(), "?token=demo#/overview") {
		t.Fatalf("banner: %s", out.String())
	}
	if code, _, errOut := runCLI(t, "serve", "-addr", "0.0.0.0:0", "../../testdata/bad"); code != 2 || !strings.Contains(errOut, "-allow-remote") {
		t.Fatalf("remote bind: %d %s", code, errOut)
	}
	if code, _, _ := runCLI(t, "serve"); code != 2 {
		t.Fatal("serve without paths")
	}
}
