package dockerfile

import (
	"reflect"
	"testing"
)

func TestExpand(t *testing.T) {
	vars := map[string]string{"A": "x", "EMPTY": ""}
	cases := map[string]string{
		"$A":            "x",
		"${A}y":         "xy",
		"${B:-def}":     "def",
		"${EMPTY:-def}": "def",
		"${EMPTY-def}":  "",
		"${A:+set}":     "set",
		"${B:+set}":     "",
		"${B+set}":      "",
		"${EMPTY+set}":  "set",
		`\$A`:           "$A",
		"$1x":           "$1x",
		"cost $":        "cost $",
		"plain":         "plain",
	}
	for in, want := range cases {
		if got := Expand(in, vars); got != want {
			t.Errorf("Expand(%q) = %q, want %q", in, got, want)
		}
	}
	_, missing := ExpandStrict("$NOPE-${ALSO}", vars)
	if !reflect.DeepEqual(missing, []string{"NOPE", "ALSO"}) {
		t.Fatalf("missing = %v", missing)
	}
}

func TestKeyValues(t *testing.T) {
	got := KeyValues(`A=1 B="two words" C`, false)
	want := []KV{{"A", "1", true}, {"B", "two words", true}, {"C", "", false}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	legacy := KeyValues(`GREETING hello there`, true)
	if len(legacy) != 1 || legacy[0].Value != "hello there" {
		t.Fatalf("legacy = %+v", legacy)
	}
}

func TestShellWords(t *testing.T) {
	got := ShellWords(`a "b c" 'd e' f\ g ""`)
	want := []string{"a", "b c", "d e", "f g", ""}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
}

func TestParseImageRef(t *testing.T) {
	cases := map[string]ImageRef{
		"alpine":                          {Name: "alpine"},
		"alpine:3.25":                     {Name: "alpine", Tag: "3.25"},
		"localhost:5000/app":              {Name: "localhost:5000/app"},
		"localhost:5000/app:1.2@sha256:a": {Name: "localhost:5000/app", Tag: "1.2", Digest: "sha256:a"},
		"node@sha256:b":                   {Name: "node", Digest: "sha256:b"},
	}
	for in, want := range cases {
		got := ParseImageRef(in)
		if got != want {
			t.Errorf("ParseImageRef(%q) = %+v, want %+v", in, got, want)
		}
		if got.String() != in {
			t.Errorf("String() = %q, want %q", got.String(), in)
		}
	}
	if n := ParseImageRef("docker.io/library/node:22").ShortName(); n != "node" {
		t.Fatalf("short name = %q", n)
	}
}
