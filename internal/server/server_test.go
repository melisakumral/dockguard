package server

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func demoPaths() []string {
	return []string{"../../testdata/bad/Dockerfile", "../../testdata/bad/docker-compose.yml", "../../testdata/good/Dockerfile"}
}

func newServer(t *testing.T, paths []string) *Server {
	t.Helper()
	s, err := New(Config{Addr: "127.0.0.1:0", Token: "t0ken", Paths: paths, Logger: quiet(), Poll: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestCheckBind(t *testing.T) {
	for _, ok := range []string{"127.0.0.1:7979", "[::1]:7979", "localhost:7979"} {
		if err := CheckBind(ok, false); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"0.0.0.0:7979", "192.0.2.10:7979", ":7979"} {
		if err := CheckBind(bad, false); err == nil {
			t.Errorf("%s accepted without -allow-remote", bad)
		}
	}
	if err := CheckBind("0.0.0.0:7979", true); err != nil {
		t.Error("-allow-remote must permit any address")
	}
	if err := CheckBind("nonsense", false); err == nil {
		t.Error("an address without a port must fail")
	}
}

func TestNewRequiresPathsAndMakesToken(t *testing.T) {
	if _, err := New(Config{Addr: "127.0.0.1:0"}); err == nil {
		t.Fatal("no paths must fail")
	}
	s, err := New(Config{Addr: "127.0.0.1:0", Paths: demoPaths(), Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Token()) != 32 {
		t.Fatalf("token = %q", s.Token())
	}
}

func TestStateEndpoint(t *testing.T) {
	s := newServer(t, demoPaths())
	h := s.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/state", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", rec.Code)
	}

	for _, set := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set(TokenHeader, "t0ken") },
		func(r *http.Request) { r.Header.Set("Authorization", "Bearer t0ken") },
		func(r *http.Request) { r.URL.RawQuery = "token=t0ken" },
	} {
		req := httptest.NewRequest("GET", "/api/state", nil)
		set(req)
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("with token: %d", rec.Code)
		}
	}
	if rec.Header().Get("Cache-Control") != "no-cache" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("security headers")
	}
	body := rec.Body.String()
	if strings.Contains(body, "fake-demo-password") || strings.Contains(body, "not-a-real-secret") {
		t.Fatal("state leaks a demo secret")
	}
	var st State
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Files) != 3 || st.Version != 1 || len(st.Rules) == 0 {
		t.Fatalf("state = %+v", st.Summary)
	}
	df := st.Files[0]
	if len(df.Layers) == 0 || len(df.Stages) != 1 || df.Fix == nil || df.Fix.ScoreAfter <= df.Score {
		t.Fatalf("dockerfile view = layers %d stages %d fix %+v", len(df.Layers), len(df.Stages), df.Fix)
	}
	risky := 0
	for _, l := range df.Layers {
		if l.Severity != "" {
			risky++
		}
	}
	if risky == 0 {
		t.Fatal("no risky layers")
	}
	co := st.Files[1]
	if len(co.Services) != 3 || co.Services[2].Name != "agent" || !co.Services[2].Privileged || co.Services[2].Worst != "critical" {
		t.Fatalf("compose view = %+v", co.Services)
	}
	if st.RuleHits["DG201"] != 1 {
		t.Fatalf("rule hits = %v", st.RuleHits)
	}
}

func TestStaticAndHealth(t *testing.T) {
	h := newServer(t, demoPaths()).Handler()
	for path, want := range map[string]string{"/": "<!doctype html>", "/healthz": `"ok"`} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != 200 || !strings.Contains(strings.ToLower(rec.Body.String()), want) {
			t.Errorf("%s: %d %.60q", path, rec.Code, rec.Body.String())
		}
	}
}

func TestEventsAndReload(t *testing.T) {
	dir := t.TempDir()
	df := filepath.Join(dir, "Dockerfile")
	if err := os.WriteFile(df, []byte("FROM alpine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := newServer(t, []string{df})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()

	resp, err := http.Get("http://" + ln.Addr().String() + "/api/events?token=t0ken")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	waitFor := func(want string) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case l := <-lines:
				if strings.Contains(l, want) {
					return
				}
			case <-deadline:
				t.Fatalf("no %q event", want)
			}
		}
	}
	waitFor(`"version":1`)
	if err := os.WriteFile(df, []byte("FROM alpine:3.25\nUSER 10001\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitFor(`"version":2`)
	if s.State().Files[0].Score <= 70 {
		t.Fatalf("score after edit = %d", s.State().Files[0].Score)
	}
}
