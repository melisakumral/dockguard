package rules

import (
	"fmt"
	"strings"

	"github.com/melisakumral/dockguard/internal/compose"
	"github.com/melisakumral/dockguard/internal/dockerfile"
)

// publishedSensitive extends the Dockerfile list with databases and
// caches that should stay on the internal compose network.
var publishedSensitive = map[int]string{
	1433:  "SQL Server",
	3306:  "MySQL",
	5432:  "PostgreSQL",
	6379:  "Redis",
	9200:  "Elasticsearch",
	11211: "Memcached",
	27017: "MongoDB",
	2379:  "etcd",
	10250: "kubelet",
}

// dangerousCaps are capabilities that commonly lead to a container escape.
var dangerousCaps = map[string]Severity{
	"ALL":             Critical,
	"SYS_ADMIN":       Critical,
	"SYS_MODULE":      Critical,
	"SYS_PTRACE":      High,
	"SYS_RAWIO":       High,
	"NET_ADMIN":       High,
	"DAC_READ_SEARCH": High,
	"BPF":             High,
	"PERFMON":         Medium,
	"SYS_TIME":        Medium,
	"NET_RAW":         Low,
}

// sensitiveMounts are host paths that must not be mounted into a service.
var sensitiveMounts = []string{
	"/var/run/docker.sock", "/run/docker.sock", "/var/run/containerd", "/run/containerd",
	"/var/lib/docker", "/etc", "/proc", "/sys", "/root", "/boot", "/dev", "/var/run", "/run",
}

// CheckCompose runs every enabled compose rule.
func CheckCompose(f *compose.File, opts Options) []Finding {
	c := &coChecker{f: f, opts: opts}
	for _, s := range f.Services {
		c.service(s)
	}
	for i := range c.out {
		c.out[i].File = f.Path
	}
	SortFindings(c.out)
	return c.out
}

type coChecker struct {
	f    *compose.File
	opts Options
	out  []Finding
}

func (c *coChecker) add(id string, s *compose.Service, line int, msg, suggestion string) *Finding {
	if !c.opts.enabled(id) {
		return nil
	}
	if line <= 0 {
		line = s.Line
	}
	if line <= 0 {
		line = 1
	}
	fd := newFinding(id, line, line, msg)
	fd.Service = s.Name
	fd.Suggestion = suggestion
	if line-1 < len(c.f.Lines) {
		fd.Evidence = Redact(strings.TrimSpace(c.f.Lines[line-1]))
	}
	c.out = append(c.out, fd)
	return &c.out[len(c.out)-1]
}

func (c *coChecker) service(s *compose.Service) {
	if s.Privileged.On {
		c.add("DG201", s, s.Privileged.Line, s.Name+" runs privileged", "remove `privileged: true`")
	}
	for _, cp := range s.CapAdd {
		name := strings.ToUpper(strings.TrimPrefix(strings.ToUpper(cp.Value), "CAP_"))
		if sev, ok := dangerousCaps[name]; ok {
			if fd := c.add("DG202", s, cp.Line, fmt.Sprintf("%s adds %s", s.Name, name), "cap_drop: [ALL] and remove "+name); fd != nil {
				fd.Severity = sev
			}
		}
	}
	if s.NetworkMode.Value == "host" {
		c.add("DG203", s, s.NetworkMode.Line, s.Name+" shares the host network", "remove network_mode and publish ports on 127.0.0.1")
	}
	for _, ns := range []struct {
		key string
		v   compose.Value
	}{{"pid", s.Pid}, {"ipc", s.IPC}, {"userns_mode", s.UsernsMode}} {
		if ns.v.Value == "host" {
			c.add("DG204", s, ns.v.Line, fmt.Sprintf("%s shares the host %s namespace", s.Name, ns.key), "remove `"+ns.key+": host`")
		}
	}
	for _, p := range s.Ports {
		c.port(s, p)
	}
	for _, e := range s.Environment {
		if e.HasValue && IsSecret(e.Key, e.Value) {
			c.add("DG207", s, e.Line, fmt.Sprintf("%s sets %s in plain text", s.Name, e.Key),
				fmt.Sprintf("%s: ${%s:?set %s}", e.Key, e.Key, e.Key))
		}
	}
	for _, v := range s.Volumes {
		c.volume(s, v)
	}
	if user := s.User.Value; !s.User.Set || user == "" || user == "root" || user == "0" || strings.HasPrefix(user, "0:") || strings.HasPrefix(user, "root:") {
		msg := s.Name + " sets no user"
		if s.User.Set {
			msg = s.Name + " runs as " + user
		}
		c.add("DG209", s, s.User.Line, msg, `user: "10001:10001"`)
	}
	if !s.ReadOnly.On {
		c.add("DG210", s, s.ReadOnly.Line, s.Name+" has a writable root filesystem", "read_only: true")
	}
	if s.Image.Set && !s.Build {
		ref := dockerfile.ParseImageRef(s.Image.Value)
		if ref.Digest == "" && (ref.Tag == "" || ref.Tag == "latest") && !strings.Contains(s.Image.Value, "$") {
			sugg := ref.Name + ":<version>"
			if tag, ok := KnownTag(s.Image.Value); ok {
				sugg = ref.Name + ":" + tag
			}
			c.add("DG211", s, s.Image.Line, fmt.Sprintf("%s uses %s", s.Name, s.Image.Value), "image: "+sugg)
		}
	}
	nnp := false
	for _, o := range s.SecurityOpt {
		v := strings.ToLower(strings.ReplaceAll(o.Value, "=", ":"))
		switch {
		case v == "no-new-privileges" || v == "no-new-privileges:true":
			nnp = true
		case strings.HasSuffix(v, ":unconfined") || v == "label:disable" || v == "label:type:spc_t":
			c.add("DG214", s, o.Line, fmt.Sprintf("%s sets %s", s.Name, o.Value), "remove "+o.Value)
		}
	}
	if !nnp && !s.Privileged.On {
		c.add("DG212", s, 0, s.Name+" allows privilege escalation through setuid binaries", `security_opt: ["no-new-privileges:true"]`)
	}
	dropped := false
	for _, d := range s.CapDrop {
		if strings.EqualFold(d.Value, "ALL") {
			dropped = true
		}
	}
	if !dropped && !s.Privileged.On {
		c.add("DG213", s, 0, s.Name+" keeps the default capability set", "cap_drop: [ALL]")
	}
}

func (c *coChecker) port(s *compose.Service, p compose.Port) {
	check := func(field string) (int, string) {
		lo, hi := portRange(field)
		for port, name := range sensitivePorts {
			if port >= lo && port <= hi {
				return port, name
			}
		}
		for port, name := range publishedSensitive {
			if port >= lo && port <= hi {
				return port, name
			}
		}
		return 0, ""
	}
	loopback := p.HostIP == "127.0.0.1" || p.HostIP == "::1" || p.HostIP == "localhost"
	port, name := check(p.Target)
	if port == 0 {
		port, name = check(p.Published)
	}
	if port != 0 && !loopback {
		c.add("DG205", s, p.Line, fmt.Sprintf("%s publishes %d (%s)", s.Name, port, name), "remove the port or bind it to 127.0.0.1")
		return
	}
	if p.HostIP == "" || p.HostIP == "0.0.0.0" || p.HostIP == "::" {
		host := p.Published
		if host == "" {
			host = p.Target
		}
		c.add("DG206", s, p.Line, fmt.Sprintf("%s publishes %s on every interface", s.Name, p.Raw),
			fmt.Sprintf(`"127.0.0.1:%s:%s"`, host, p.Target))
	}
}

func (c *coChecker) volume(s *compose.Service, v compose.Volume) {
	if v.Type != "bind" {
		return
	}
	src := strings.TrimRight(v.Source, "/")
	if src == "" {
		src = "/"
	}
	for _, m := range sensitiveMounts {
		if src == "/" || src == m || strings.HasPrefix(src, m+"/") {
			fd := c.add("DG208", s, v.Line, fmt.Sprintf("%s mounts %s", s.Name, v.Source), "remove the mount")
			if fd != nil && v.ReadOnly && !strings.Contains(src, "docker.sock") && !strings.Contains(src, "containerd") {
				fd.Severity = High
			}
			return
		}
	}
}
