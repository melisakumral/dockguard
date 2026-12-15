package compose

import "testing"

const sample = `services:
  web:
    image: nginx:latest
    privileged: true
    cap_add:
      - SYS_ADMIN
    network_mode: host
    pid: host
    user: root
    read_only: false
    security_opt: ["seccomp:unconfined"]
    ports:
      - "22:22"
      - "127.0.0.1:8080:80/tcp"
      - "[::1]:9090:9090"
      - 3000
    environment:
      - DB_PASSWORD=fake-demo-password
      - DEBUG
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - data:/data:ro
      - type: bind
        source: /etc
        target: /host-etc
        read_only: true
  worker:
    build: .
volumes:
  data: {}
`

func TestParseServices(t *testing.T) {
	f, err := ParseBytes([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Services) != 2 {
		t.Fatalf("services = %d", len(f.Services))
	}
	w := f.Services[0]
	if w.Name != "web" || w.Line != 2 || w.Image.Value != "nginx:latest" || w.Image.Line != 3 {
		t.Fatalf("web = %+v", w)
	}
	if !w.Privileged.On || w.ReadOnly.On || !w.ReadOnly.Set {
		t.Fatal("flags")
	}
	if len(w.CapAdd) != 1 || w.CapAdd[0].Value != "SYS_ADMIN" || w.NetworkMode.Value != "host" || w.Pid.Value != "host" {
		t.Fatal("namespaces and caps")
	}
	if w.SecurityOpt[0].Value != "seccomp:unconfined" || w.User.Value != "root" {
		t.Fatal("security_opt / user")
	}
	if len(w.Ports) != 4 {
		t.Fatalf("ports = %+v", w.Ports)
	}
	if p := w.Ports[1]; p.HostIP != "127.0.0.1" || p.Published != "8080" || p.Target != "80" || p.Protocol != "tcp" {
		t.Fatalf("port 1 = %+v", p)
	}
	if p := w.Ports[2]; p.HostIP != "::1" || p.Target != "9090" {
		t.Fatalf("ipv6 port = %+v", p)
	}
	if p := w.Ports[3]; p.Target != "3000" || p.Published != "" {
		t.Fatalf("bare port = %+v", p)
	}
	if e := w.Environment; len(e) != 2 || e[0].Key != "DB_PASSWORD" || !e[0].HasValue || e[1].HasValue {
		t.Fatalf("env = %+v", e)
	}
	if v := w.Volumes; v[0].Type != "bind" || v[1].Type != "volume" || !v[1].ReadOnly || v[2].Source != "/etc" || !v[2].ReadOnly {
		t.Fatalf("volumes = %+v", v)
	}
	if !f.Services[1].Build {
		t.Fatal("worker build")
	}
}

func TestParseJSONCompose(t *testing.T) {
	src := `{
  "services": {
    "api": {
      "image": "example.com/api:1.0",
      "privileged": true,
      "ports": ["0.0.0.0:2375:2375"],
      "environment": {"API_TOKEN": "demo-token-not-real"}
    }
  }
}`
	f, err := ParseBytes([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if !f.JSON || len(f.Services) != 1 {
		t.Fatal("json service")
	}
	a := f.Services[0]
	if a.Line != 3 || a.Image.Line != 4 || !a.Privileged.On {
		t.Fatalf("api = %+v", a)
	}
	if a.Ports[0].Published != "2375" || a.Ports[0].HostIP != "0.0.0.0" {
		t.Fatalf("port = %+v", a.Ports[0])
	}
	if a.Environment[0].Value != "demo-token-not-real" || a.Environment[0].Line != 7 {
		t.Fatalf("env = %+v", a.Environment)
	}
	if _, err := ParseBytes([]byte(`{"services": {}} trailing`)); err == nil {
		t.Fatal("trailing data must fail")
	}
}

func TestParseVolumeWindowsAndLooksLike(t *testing.T) {
	v := ParseVolume(`C:\data:/data:ro`, 1)
	if v.Source != `C:\data` || v.Target != "/data" || !v.ReadOnly || v.Type != "bind" {
		t.Fatalf("windows volume = %+v", v)
	}
	if root := ParseVolume("/:/host:ro", 1); root.Source != "/" || root.Target != "/host" || !root.ReadOnly || root.Type != "bind" {
		t.Fatalf("host root volume = %+v", root)
	}
	if !LooksLikeCompose([]byte("services:\n  a: {}\n")) || LooksLikeCompose([]byte("FROM alpine\n")) {
		t.Fatal("LooksLikeCompose")
	}
	if !LooksLikeCompose([]byte(`{"services":{}}`)) {
		t.Fatal("json LooksLikeCompose")
	}
}

func TestBadTopLevel(t *testing.T) {
	if _, err := ParseBytes([]byte("- a\n- b\n")); err == nil {
		t.Fatal("a sequence at the top level must fail")
	}
	if _, err := ParseBytes([]byte("services: [a]\n")); err == nil {
		t.Fatal("services as a list must fail")
	}
}
