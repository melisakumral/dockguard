package compose

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strings"
)

// Port is one entry of a service's "ports" list.
type Port struct {
	Raw       string
	HostIP    string // empty: all interfaces
	Published string // host port or range; empty: random
	Target    string // container port or range
	Protocol  string
	Line      int
}

// Volume is one entry of a service's "volumes" list.
type Volume struct {
	Raw      string
	Type     string // bind, volume, tmpfs
	Source   string
	Target   string
	ReadOnly bool
	Line     int
}

// EnvVar is one environment entry.
type EnvVar struct {
	Key      string
	Value    string
	HasValue bool
	Line     int
}

// Value is a scalar setting with the line it was written on.
type Value struct {
	Value string
	Line  int
	Set   bool
}

// Flag is a boolean setting with its line.
type Flag struct {
	On   bool
	Set  bool
	Line int
}

// Service is the security-relevant subset of a compose service.
type Service struct {
	Name        string
	Line        int
	Image       Value
	Build       bool
	Ports       []Port
	Privileged  Flag
	ReadOnly    Flag
	CapAdd      []Value
	CapDrop     []Value
	SecurityOpt []Value
	NetworkMode Value
	Pid         Value
	IPC         Value
	UsernsMode  Value
	User        Value
	Environment []EnvVar
	Volumes     []Volume
}

// File is a parsed compose file.
type File struct {
	Path     string
	Services []*Service
	Lines    []string
	JSON     bool
}

// ParseFile reads and parses the compose file at path.
func ParseFile(path string) (*File, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the user names the file to lint
	if err != nil {
		return nil, err
	}
	f, err := ParseBytes(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f.Path = path
	return f, nil
}

// ParseBytes parses YAML or, when the document starts with "{", JSON.
func ParseBytes(data []byte) (*File, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	var root *Node
	var err error
	isJSON := len(trimmed) > 0 && trimmed[0] == '{'
	if isJSON {
		root, err = ParseJSON(data)
	} else {
		root, err = ParseYAML(data)
	}
	if err != nil {
		return nil, err
	}
	f := &File{JSON: isJSON, Lines: strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")}
	if root.Kind == Null {
		return f, nil
	}
	if root.Kind != Map {
		return nil, fmt.Errorf("the top level must be a mapping")
	}
	svcs := root.Get("services")
	if svcs == nil || svcs.Kind == Null {
		return f, nil
	}
	if svcs.Kind != Map {
		return nil, fmt.Errorf("line %d: services must be a mapping", svcs.Line)
	}
	for i, name := range svcs.Keys {
		s, err := service(name, svcs.Vals[i], svcs.KLines[i])
		if err != nil {
			return nil, err
		}
		f.Services = append(f.Services, s)
	}
	return f, nil
}

// LooksLikeCompose reports whether data has a top-level "services" key.
func LooksLikeCompose(data []byte) bool {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return bytes.Contains(trimmed, []byte(`"services"`))
	}
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.TrimRight(l, "\r \t"), "services:") {
			return true
		}
	}
	return false
}

func service(name string, n *Node, line int) (*Service, error) {
	s := &Service{Name: name, Line: line}
	if n.Kind == Null {
		return s, nil
	}
	if n.Kind != Map {
		return nil, fmt.Errorf("line %d: service %q must be a mapping", n.Line, name)
	}
	s.Image = value(n.Get("image"))
	s.Build = n.Get("build") != nil
	s.Privileged = flag(n.Get("privileged"))
	s.ReadOnly = flag(n.Get("read_only"))
	s.CapAdd = values(n.Get("cap_add"))
	s.CapDrop = values(n.Get("cap_drop"))
	s.SecurityOpt = values(n.Get("security_opt"))
	s.NetworkMode = value(n.Get("network_mode"))
	s.Pid = value(n.Get("pid"))
	s.IPC = value(n.Get("ipc"))
	s.UsernsMode = value(n.Get("userns_mode"))
	s.User = value(n.Get("user"))
	if p := n.Get("ports"); p != nil {
		for _, it := range p.Items {
			s.Ports = append(s.Ports, port(it))
		}
	}
	if v := n.Get("volumes"); v != nil {
		for _, it := range v.Items {
			s.Volumes = append(s.Volumes, volume(it))
		}
	}
	s.Environment = environment(n.Get("environment"))
	return s, nil
}

func value(n *Node) Value {
	if n == nil || n.Kind != Scalar {
		if n != nil {
			return Value{Line: n.Line}
		}
		return Value{}
	}
	return Value{Value: n.Value, Line: n.Line, Set: true}
}

func flag(n *Node) Flag {
	if n == nil {
		return Flag{}
	}
	b, ok := n.Bool()
	return Flag{On: b, Set: ok, Line: n.Line}
}

func values(n *Node) []Value {
	if n == nil {
		return nil
	}
	if n.Kind == Scalar {
		return []Value{value(n)}
	}
	var out []Value
	for _, it := range n.Items {
		if it.Kind == Scalar {
			out = append(out, value(it))
		}
	}
	return out
}

func environment(n *Node) []EnvVar {
	if n == nil {
		return nil
	}
	var out []EnvVar
	switch n.Kind {
	case Map:
		for i, k := range n.Keys {
			v := n.Vals[i]
			out = append(out, EnvVar{Key: k, Value: v.Value, HasValue: v.Kind == Scalar, Line: v.Line})
		}
	case Seq:
		for _, it := range n.Items {
			k, v, ok := strings.Cut(it.Value, "=")
			out = append(out, EnvVar{Key: k, Value: v, HasValue: ok, Line: it.Line})
		}
	}
	return out
}

// port reads the short ("127.0.0.1:8080:80/tcp") or long syntax.
func port(n *Node) Port {
	if n.Kind == Map {
		p := Port{
			Target:    n.Get("target").Value0(),
			Published: n.Get("published").Value0(),
			HostIP:    n.Get("host_ip").Value0(),
			Protocol:  n.Get("protocol").Value0(),
			Line:      n.Line,
		}
		p.Raw = fmt.Sprintf("%s:%s:%s", p.HostIP, p.Published, p.Target)
		return p
	}
	return ParsePort(n.Value, n.Line)
}

// Value0 returns a scalar's value, or "" for nil and non-scalars.
func (n *Node) Value0() string {
	if n == nil || n.Kind != Scalar {
		return ""
	}
	return n.Value
}

// ParsePort reads the short port syntax
// [HOST_IP:][HOST_PORT:]CONTAINER_PORT[/PROTOCOL].
func ParsePort(raw string, line int) Port {
	p := Port{Raw: raw, Line: line}
	s := raw
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s, p.Protocol = s[:i], s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if end := strings.Index(s, "]"); end > 0 {
			p.HostIP = s[1:end]
			s = strings.TrimPrefix(s[end+1:], ":")
		}
	}
	parts := strings.Split(s, ":")
	switch {
	case len(parts) == 1:
		p.Target = parts[0]
	case len(parts) == 2:
		p.Published, p.Target = parts[0], parts[1]
	default:
		n := len(parts)
		p.Target, p.Published = parts[n-1], parts[n-2]
		if p.HostIP == "" {
			p.HostIP = strings.Join(parts[:n-2], ":")
		}
	}
	return p
}

// volume reads the short ("src:dst:ro") or long syntax.
func volume(n *Node) Volume {
	if n.Kind == Map {
		v := Volume{
			Type:   n.Get("type").Value0(),
			Source: n.Get("source").Value0(),
			Target: n.Get("target").Value0(),
			Line:   n.Line,
		}
		v.ReadOnly, _ = n.Get("read_only").Bool()
		v.Raw = v.Source + ":" + v.Target
		if v.Type == "" {
			v.Type = "volume"
		}
		return v
	}
	return ParseVolume(n.Value, n.Line)
}

// ParseVolume reads the short volume syntax SOURCE:TARGET[:MODE].
func ParseVolume(raw string, line int) Volume {
	v := Volume{Raw: raw, Line: line, Type: "volume"}
	parts := strings.Split(raw, ":")
	// A Windows drive letter ("C:\data:/data") splits into an extra part.
	if len(parts) >= 3 && isDriveLetter(parts[0]) && (strings.HasPrefix(parts[1], `\`) || strings.HasPrefix(parts[1], "/")) {
		parts = append([]string{parts[0] + ":" + parts[1]}, parts[2:]...)
	}
	switch len(parts) {
	case 1:
		v.Target = parts[0]
		return v
	default:
		v.Source, v.Target = parts[0], parts[1]
		if len(parts) > 2 {
			for _, m := range strings.Split(parts[2], ",") {
				if m == "ro" || m == "readonly" {
					v.ReadOnly = true
				}
			}
		}
	}
	if IsHostPath(v.Source) {
		v.Type = "bind"
	}
	return v
}

// IsHostPath reports whether a volume source is a host path rather than a
// named volume.
func IsHostPath(s string) bool {
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~") || strings.HasPrefix(s, "$") {
		return true
	}
	return len(s) >= 2 && s[1] == ':' // C:\...
}

// ServiceNames returns the service names in sorted order.
func (f *File) ServiceNames() []string {
	out := make([]string, 0, len(f.Services))
	for _, s := range f.Services {
		out = append(out, s.Name)
	}
	sort.Strings(out)
	return out
}

func isDriveLetter(s string) bool {
	return len(s) == 1 && (s[0] >= 'A' && s[0] <= 'Z' || s[0] >= 'a' && s[0] <= 'z')
}
