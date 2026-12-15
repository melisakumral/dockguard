package rules

import (
	"strings"
	"testing"
)

func TestCatalogIsConsistent(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range All() {
		if seen[r.ID] || seen[r.Name] {
			t.Errorf("duplicate rule %s/%s", r.ID, r.Name)
		}
		seen[r.ID], seen[r.Name] = true, true
		if r.Title == "" || r.Description == "" || r.Remediation == "" || len(r.Tags) == 0 {
			t.Errorf("%s is missing text", r.ID)
		}
		wantPrefix := map[Target]string{Dockerfile: "DG1", Compose: "DG2"}[r.Target]
		if !strings.HasPrefix(r.ID, wantPrefix) {
			t.Errorf("%s has target %s", r.ID, r.Target)
		}
	}
	if r, ok := Get("pipe-to-shell"); !ok || r.ID != "DG109" {
		t.Fatal("lookup by name")
	}
}

func TestScore(t *testing.T) {
	mk := func(id string, s Severity) Finding { return Finding{RuleID: id, Severity: s} }
	cases := []struct {
		fs   []Finding
		want int
	}{
		{nil, 100},
		{[]Finding{mk("A", Low)}, 97},
		{[]Finding{mk("A", High), mk("A", High)}, 100 - 15 - 8},
		{[]Finding{mk("A", High), mk("A", High), mk("A", High), mk("A", High)}, 70},
		{[]Finding{mk("A", Info), mk("B", Info)}, 100},
		{[]Finding{mk("A", Critical), mk("B", Critical), mk("C", Critical), mk("D", Critical)}, 0},
	}
	for i, c := range cases {
		if got := Score(c.fs); got != c.want {
			t.Errorf("case %d: score %d, want %d", i, got, c.want)
		}
	}
	for score, grade := range map[int]string{100: "A", 90: "A", 80: "B", 60: "C", 45: "D", 10: "F"} {
		if Grade(score) != grade {
			t.Errorf("Grade(%d) = %s", score, Grade(score))
		}
	}
}

func TestSeverity(t *testing.T) {
	s, err := ParseSeverity("HIGH")
	if err != nil || s != High {
		t.Fatal("parse")
	}
	if _, err := ParseSeverity("severe"); err == nil {
		t.Fatal("unknown severity")
	}
	b, _ := Critical.MarshalText()
	var back Severity
	if err := back.UnmarshalText(b); err != nil || back != Critical {
		t.Fatal("round trip")
	}
	if Worst(nil) != -1 || Worst([]Finding{{Severity: Low}, {Severity: High}}) != High {
		t.Fatal("worst")
	}
	if c := Counts([]Finding{{Severity: Low}}); c["low"] != 1 || c["critical"] != 0 {
		t.Fatal("counts")
	}
}

func TestSecretDetection(t *testing.T) {
	gh := "gh" + "p_" + strings.Repeat("a1B2", 9)
	cases := []struct {
		key, value string
		want       bool
	}{
		{"DB_PASSWORD", "fake", true},
		{"db_password", "${DB_PASSWORD}", false},
		{"DB_PASSWORD", "$DB_PASSWORD", false},
		{"DB_PASSWORD", "${DB_PASSWORD:?required}", false},
		{"DB_PASSWORD", "${DB_PASSWORD:-fallback}", true},
		{"DB_PASSWORD_FILE", "/run/secrets/db", false},
		{"TOKEN_URL", "https://example.com/token", false},
		{"API_KEY", "", false},
		{"NOTES", gh, true},
		{"GREETING", "hello", false},
	}
	for _, c := range cases {
		if got := IsSecret(c.key, c.value); got != c.want {
			t.Errorf("IsSecret(%q, %q) = %v", c.key, c.value, got)
		}
	}
}

func TestRedact(t *testing.T) {
	gh := "gh" + "p_" + strings.Repeat("a1B2", 9)
	cases := map[string]string{
		"ENV DB_PASSWORD=fake-pass APP=1":      "ENV DB_PASSWORD=**** APP=1",
		`ENV API_TOKEN="two words"`:            `ENV API_TOKEN="****"`,
		"ENV SECRET_KEY plain value":           "ENV SECRET_KEY ****",
		"POSTGRES_PASSWORD: fake":              "POSTGRES_PASSWORD: ****",
		"- POSTGRES_PASSWORD=fake":             "- POSTGRES_PASSWORD=****",
		"url: postgres://app:fake-pass@db/app": "url: postgres://app:****@db/app",
		"RUN echo " + gh:                       "RUN echo ghp_****",
		"ENV DB_PASSWORD_FILE=/run/secrets/db": "ENV DB_PASSWORD_FILE=/run/secrets/db",
		"DB_PASSWORD: ${DB_PASSWORD:?set it}":  "DB_PASSWORD: ${DB_PASSWORD:?set it}",
		"the token expired":                    "the token expired",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}
