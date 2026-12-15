package logging

import (
	"bytes"
	"strings"
	"testing"
)

func TestLevels(t *testing.T) {
	var b bytes.Buffer
	log, err := New(&b, "warn", false)
	if err != nil {
		t.Fatal(err)
	}
	log.Info("hidden")
	log.Warn("shown", "file", "Dockerfile")
	if strings.Contains(b.String(), "hidden") || !strings.Contains(b.String(), "shown") {
		t.Errorf("output: %s", b.String())
	}
	for _, lv := range []string{"debug", "info", "warning", "error", ""} {
		if _, err := New(&b, lv, false); err != nil {
			t.Errorf("level %q rejected: %v", lv, err)
		}
	}
	if _, err := New(&b, "loud", false); err == nil {
		t.Error("unknown level accepted")
	}
}

func TestJSON(t *testing.T) {
	var b bytes.Buffer
	log, _ := New(&b, "", true)
	log.Info("scanned", "score", 100)
	if !strings.HasPrefix(b.String(), "{") || !strings.Contains(b.String(), `"score":100`) {
		t.Errorf("output: %s", b.String())
	}
}
