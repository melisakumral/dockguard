package rules

import (
	"strings"
	"testing"

	"github.com/melisakumral/dockguard/internal/compose"
)

func checkCompose(t *testing.T, path string) []Finding {
	t.Helper()
	f, err := compose.ParseFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return CheckCompose(f, Options{})
}

func TestBadCompose(t *testing.T) {
	fs := checkCompose(t, "../../testdata/bad/docker-compose.yml")
	got := ids(fs)
	for _, id := range []string{"DG201", "DG202", "DG203", "DG204", "DG205", "DG206", "DG207", "DG208",
		"DG209", "DG210", "DG211", "DG212", "DG213", "DG214"} {
		if got[id] == 0 {
			t.Errorf("missing %s; got %v", id, got)
		}
	}
	for _, f := range fs {
		if f.Service == "" {
			t.Errorf("%s has no service", f.RuleID)
		}
		if strings.Contains(f.Evidence, "not-a-real-secret") || strings.Contains(f.Evidence, "fake-demo-password") {
			t.Errorf("%s leaks a secret: %q", f.RuleID, f.Evidence)
		}
		if f.RuleID == "DG202" && strings.Contains(f.Message, "SYS_ADMIN") && f.Severity != Critical {
			t.Errorf("SYS_ADMIN must be critical")
		}
		if f.RuleID == "DG208" && strings.Contains(f.Message, "docker.sock") && f.Severity != Critical {
			t.Errorf("docker.sock must be critical")
		}
		if f.RuleID == "DG208" && strings.Contains(f.Message, "mounts /") && f.Service == "agent" && f.Severity != High {
			t.Errorf("read-only host root is high, got %s", f.Severity)
		}
	}
	if got["DG212"] != 2 {
		t.Errorf("privileged services skip no-new-privileges; got %d", got["DG212"])
	}
}

func TestBadComposeJSON(t *testing.T) {
	fs := checkCompose(t, "../../testdata/bad/compose.json")
	got := ids(fs)
	for _, id := range []string{"DG202", "DG205", "DG206", "DG207", "DG211"} {
		if got[id] == 0 {
			t.Errorf("missing %s; got %v", id, got)
		}
	}
	if fd := find(fs, "DG207"); fd == nil || fd.Line != 7 {
		t.Fatalf("json secret line: %+v", fd)
	}
}

func TestGoodComposeIsClean(t *testing.T) {
	if fs := checkCompose(t, "../../testdata/good/docker-compose.yml"); len(fs) != 0 {
		t.Fatalf("good compose has findings: %+v", fs)
	}
}

func TestComposeEdgeCases(t *testing.T) {
	src := `services:
  a:
    build: .
    image: shop/a
    user: "10001"
    read_only: true
    cap_drop: [all]
    security_opt: ["no-new-privileges"]
    ports: ["127.0.0.1:5432:5432", "[::1]:6379:6379"]
    environment:
      TOKEN_URL: https://auth.example.com/token
      DB_PASSWORD: ${DB_PASSWORD}
      FALLBACK_SECRET: ${X:-fake-fallback}
    volumes:
      - ./data:/data
      - /etc/ssl/certs:/etc/ssl/certs:ro
`
	f, err := compose.ParseBytes([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	fs := CheckCompose(f, Options{})
	got := ids(fs)
	if got["DG211"] != 0 || got["DG205"] != 0 || got["DG206"] != 0 {
		t.Fatalf("built image and loopback ports are fine: %v", got)
	}
	if got["DG207"] != 1 {
		t.Fatalf("only the hardcoded fallback is a secret: %v", got)
	}
	if fd := find(fs, "DG208"); fd == nil || fd.Severity != High {
		t.Fatalf("read-only /etc subtree is high: %+v", fd)
	}
}
