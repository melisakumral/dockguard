package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/melisakumral/dockguard/internal/rules"
)

func TestNameKindAndDetect(t *testing.T) {
	cases := map[string]Kind{
		"Dockerfile":            Dockerfile,
		"build/Dockerfile.prod": Dockerfile,
		"api.dockerfile":        Dockerfile,
		"Containerfile":         Dockerfile,
		"docker-compose.yml":    Compose,
		"compose.prod.yaml":     Compose,
		"docker-compose.json":   Compose,
		"stack.yml":             Auto,
		"README.md":             Auto,
	}
	for name, want := range cases {
		if got := NameKind(name); got != want {
			t.Errorf("NameKind(%q) = %q, want %q", name, got, want)
		}
	}
	if Detect("stack.yml", []byte("services:\n  a: {}\n")) != Compose {
		t.Fatal("content detection for compose")
	}
	if Detect("build.txt", []byte("FROM alpine\n")) != Dockerfile {
		t.Fatal("content detection for Dockerfile")
	}
}

func TestFileResults(t *testing.T) {
	bad := File("../../testdata/bad/Dockerfile", Auto, rules.Options{})
	if bad.Kind != Dockerfile || bad.Score != 0 || bad.Grade != "F" || len(bad.Findings) == 0 || bad.Dockerfile == nil {
		t.Fatalf("bad = %+v", bad)
	}
	good := File("../../testdata/good/docker-compose.yml", Auto, rules.Options{})
	if good.Kind != Compose || good.Score != 100 || good.Grade != "A" || good.Compose == nil {
		t.Fatalf("good = %+v", good)
	}
	if good.Findings == nil {
		t.Fatal("findings must be an empty slice, not nil, for JSON")
	}
	missing := File("../../testdata/none", Auto, rules.Options{})
	if missing.Error == "" {
		t.Fatal("missing file must report an error")
	}
	broken := Bytes("x.yml", []byte("services:\n\tbad: 1\n"), Compose, rules.Options{})
	if broken.Error == "" || broken.Score != 0 {
		t.Fatalf("broken = %+v", broken)
	}
	s := Summarize([]Result{bad, good, broken})
	if s.Files != 3 || s.MinScore != 0 || s.Errors != 1 || s.Findings != len(bad.Findings) {
		t.Fatalf("summary = %+v", s)
	}
}

func TestExpand(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"Dockerfile", "svc/compose.yaml", "node_modules/x/Dockerfile", "notes.txt"} {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("FROM alpine\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Expand([]string{dir, filepath.Join(dir, "Dockerfile")})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if _, err := Expand([]string{filepath.Join(dir, "svc", "..", "node_modules", "x", "missing")}); err == nil {
		t.Fatal("a missing path must fail")
	}
	empty := t.TempDir()
	if _, err := Expand([]string{empty}); err == nil {
		t.Fatal("an empty directory must fail")
	}
}

func TestParseKind(t *testing.T) {
	for in, want := range map[string]Kind{"": Auto, "auto": Auto, "Dockerfile": Dockerfile, "compose": Compose} {
		if got, err := ParseKind(in); err != nil || got != want {
			t.Errorf("ParseKind(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseKind("helm"); err == nil {
		t.Fatal("unknown kind")
	}
}
