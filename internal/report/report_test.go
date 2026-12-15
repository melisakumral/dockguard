package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/melisakumral/dockguard/internal/rules"
	"github.com/melisakumral/dockguard/internal/scan"
)

var tool = Tool{Name: "dockguard", Version: "test", URI: "https://github.com/melisakumral/dockguard"}

func results(t *testing.T) []scan.Result {
	t.Helper()
	return []scan.Result{
		scan.File("../../testdata/bad/Dockerfile", scan.Auto, rules.Options{}),
		scan.File("../../testdata/bad/docker-compose.yml", scan.Auto, rules.Options{}),
		scan.File("../../testdata/good/Dockerfile", scan.Auto, rules.Options{}),
	}
}

func render(t *testing.T, f Format, rs []scan.Result) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, f, tool, rs); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestParseFormat(t *testing.T) {
	for in, want := range map[string]Format{"": Table, "md": Markdown, "JSON": JSON, "sarif": SARIF} {
		if got, err := ParseFormat(in); err != nil || got != want {
			t.Errorf("ParseFormat(%q) = %q, %v", in, got, err)
		}
	}
	if _, err := ParseFormat("xml"); err == nil {
		t.Fatal("unknown format")
	}
}

func TestTable(t *testing.T) {
	out := render(t, Table, results(t))
	for _, want := range []string{"score 0/100 (F)", "DG105", "[agent] Privileged container", "fix: FROM ubuntu:24.04", "score 100/100 (A)  0 findings", "3 files,"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q", want)
		}
	}
	if strings.Contains(out, "fake-demo-password") {
		t.Fatal("table leaks a secret")
	}
}

func TestJSON(t *testing.T) {
	var doc struct {
		Tool  string `json:"tool"`
		Files []struct {
			Path     string `json:"path"`
			Score    int    `json:"score"`
			Findings []struct {
				Rule     string `json:"rule"`
				Severity string `json:"severity"`
			} `json:"findings"`
		} `json:"files"`
		Summary scan.Summary `json:"summary"`
	}
	if err := json.Unmarshal([]byte(render(t, JSON, results(t))), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Tool != "dockguard" || len(doc.Files) != 3 || doc.Files[2].Score != 100 || doc.Summary.MinScore != 0 {
		t.Fatalf("doc = %+v", doc)
	}
	if doc.Files[0].Findings[0].Severity == "" {
		t.Fatal("severity must serialize as a name")
	}
	if strings.TrimSpace(render(t, JSON, nil)) == "" {
		t.Fatal("empty results still render")
	}
}

func TestMarkdown(t *testing.T) {
	out := render(t, Markdown, results(t))
	for _, want := range []string{"# dockguard report", "| `testdata", "| critical | DG201 |", "No findings."} {
		if !strings.Contains(strings.ReplaceAll(out, "../../", ""), want) {
			t.Errorf("markdown lacks %q", want)
		}
	}
}

func TestSARIF(t *testing.T) {
	rs := append(results(t), scan.Bytes("broken.yml", []byte("services:\n\tx: 1\n"), scan.Compose, rules.Options{}))
	var log map[string]any
	if err := json.Unmarshal([]byte(render(t, SARIF, rs)), &log); err != nil {
		t.Fatal(err)
	}
	if log["version"] != "2.1.0" {
		t.Fatal("version")
	}
	run := log["runs"].([]any)[0].(map[string]any)
	driver := run["tool"].(map[string]any)["driver"].(map[string]any)
	ruleList := driver["rules"].([]any)
	if len(ruleList) != len(rules.All()) {
		t.Fatal("every rule is declared")
	}
	res := run["results"].([]any)
	if len(res) == 0 {
		t.Fatal("no results")
	}
	for _, r := range res {
		m := r.(map[string]any)
		idx := int(m["ruleIndex"].(float64))
		if ruleList[idx].(map[string]any)["id"] != m["ruleId"] {
			t.Fatalf("ruleIndex mismatch for %v", m["ruleId"])
		}
		loc := m["locations"].([]any)[0].(map[string]any)["physicalLocation"].(map[string]any)
		uri := loc["artifactLocation"].(map[string]any)["uri"].(string)
		if strings.Contains(uri, `\`) {
			t.Fatalf("uri uses backslashes: %s", uri)
		}
		if loc["region"].(map[string]any)["startLine"].(float64) < 1 {
			t.Fatal("startLine must be >= 1")
		}
		if lvl := m["level"]; lvl != "error" && lvl != "warning" && lvl != "note" {
			t.Fatalf("level %v", lvl)
		}
	}
	inv := run["invocations"].([]any)[0].(map[string]any)
	if len(inv["toolExecutionNotifications"].([]any)) != 1 {
		t.Fatal("the unreadable file becomes a notification")
	}
	sev := ruleList[0].(map[string]any)["properties"].(map[string]any)["security-severity"]
	if sev != "8.0" {
		t.Fatalf("DG101 security-severity = %v", sev)
	}
}

func TestArtifactURI(t *testing.T) {
	if got := artifactURI("./testdata/bad/Dockerfile"); got != "testdata/bad/Dockerfile" {
		t.Fatalf("relative uri = %s", got)
	}
}

func TestWriteRules(t *testing.T) {
	for _, f := range []Format{Table, JSON, Markdown} {
		var b bytes.Buffer
		if err := WriteRules(&b, f, rules.All()); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "DG214") {
			t.Errorf("%s rules output lacks DG214", f)
		}
	}
}
