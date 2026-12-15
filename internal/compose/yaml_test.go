package compose

import (
	"strings"
	"testing"
)

func mustYAML(t *testing.T, src string) *Node {
	t.Helper()
	n, err := ParseYAML([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return n
}

func TestYAMLMappingsAndSequences(t *testing.T) {
	src := `# leading comment
version: "3.9"
services:
  web:
    image: nginx:1.27   # trailing comment
    ports:
      - "8080:80"
      - 443:443
    environment:
      MODE: "a # not a comment"
  db:
    image: 'postgres:17'
    cap_add: [NET_ADMIN, "SYS_TIME"]
    labels: {team: blue, tier: "data"}
`
	n := mustYAML(t, src)
	web := n.Get("services").Get("web")
	if web.Get("image").Value != "nginx:1.27" {
		t.Fatalf("image = %q", web.Get("image").Value)
	}
	ports := web.Get("ports").Strings()
	if len(ports) != 2 || ports[0] != "8080:80" || ports[1] != "443:443" {
		t.Fatalf("ports = %q", ports)
	}
	if got := web.Get("environment").Get("MODE").Value; got != "a # not a comment" {
		t.Fatalf("quoted hash = %q", got)
	}
	db := n.Get("services").Get("db")
	if caps := db.Get("cap_add").Strings(); len(caps) != 2 || caps[1] != "SYS_TIME" {
		t.Fatalf("caps = %q", caps)
	}
	if db.Get("labels").Get("tier").Value != "data" {
		t.Fatal("flow map")
	}
	if web.Get("image").Line != 5 || n.Get("services").KLines[1] != 11 {
		t.Fatalf("lines: image %d db %d", web.Get("image").Line, n.Get("services").KLines[1])
	}
}

func TestYAMLSequenceAtKeyColumnAndMapItems(t *testing.T) {
	src := `ports:
- target: 80
  published: "8080"
  host_ip: 127.0.0.1
-   target: 22
    published: 2222
volumes:
- ./data:/data:ro
`
	n := mustYAML(t, src)
	ports := n.Get("ports")
	if ports.Kind != Seq || len(ports.Items) != 2 {
		t.Fatalf("ports = %+v", ports)
	}
	if ports.Items[0].Get("host_ip").Value != "127.0.0.1" || ports.Items[1].Get("published").Value != "2222" {
		t.Fatalf("map items = %+v", ports.Items)
	}
	if n.Get("volumes").Items[0].Value != "./data:/data:ro" {
		t.Fatal("volumes")
	}
}

func TestYAMLBlockScalars(t *testing.T) {
	src := "a: |\n  line one\n  line two\n\nb: >-\n  folded\n  text\nc: 1\n"
	n := mustYAML(t, src)
	if got := n.Get("a").Value; got != "line one\nline two\n" {
		t.Fatalf("literal = %q", got)
	}
	if got := n.Get("b").Value; got != "folded text" {
		t.Fatalf("folded = %q", got)
	}
	if n.Get("c").Value != "1" {
		t.Fatal("key after block scalar")
	}
}

func TestYAMLAnchorsAndMerge(t *testing.T) {
	src := `x-base: &base
  privileged: true
  user: root
services:
  app:
    <<: *base
    user: "10001"
  other:
    image: &img alpine:3.25
  third:
    image: *img
`
	n := mustYAML(t, src)
	app := n.Get("services").Get("app")
	if v, _ := app.Get("privileged").Bool(); !v {
		t.Fatal("merged privileged")
	}
	if app.Get("user").Value != "10001" {
		t.Fatal("explicit key must win over the merge")
	}
	if n.Get("services").Get("third").Get("image").Value != "alpine:3.25" {
		t.Fatal("scalar alias")
	}
}

func TestYAMLErrors(t *testing.T) {
	cases := map[string]string{
		"tab":       "a:\n\tb: 1\n",
		"indent":    "a: 1\n   b: 2\n",
		"alias":     "a: *nope\n",
		"not a key": "just text\n",
		"flow":      "a: [1, 2\n",
	}
	for name, src := range cases {
		if _, err := ParseYAML([]byte(src)); err == nil {
			t.Errorf("%s: expected an error", name)
		} else if !strings.Contains(err.Error(), "line") {
			t.Errorf("%s: error lacks a line: %v", name, err)
		}
	}
}

func TestYAMLDocumentsAndEmpty(t *testing.T) {
	n := mustYAML(t, "---\na: 1\n---\nb: 2\n")
	if n.Get("a") == nil || n.Get("b") != nil {
		t.Fatal("only the first document must be read")
	}
	if mustYAML(t, "# nothing\n").Kind != Null {
		t.Fatal("empty document")
	}
	if v := mustYAML(t, "a: ~\nb: null\n"); v.Get("a").Kind != Null || v.Get("b").Kind != Null {
		t.Fatal("nulls")
	}
}

func TestStripComment(t *testing.T) {
	cases := map[string]string{
		"a: b # c":        "a: b ",
		"a: 'b # c'":      "a: 'b # c'",
		`a: "x \" # y"`:   `a: "x \" # y"`,
		"url: http://x#y": "url: http://x#y",
		"# all":           "",
	}
	for in, want := range cases {
		if got := stripComment(in); got != want {
			t.Errorf("stripComment(%q) = %q, want %q", in, got, want)
		}
	}
}
