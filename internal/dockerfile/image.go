package dockerfile

import "strings"

// ImageRef is a parsed image reference such as
// "registry.example.com:5000/team/app:1.4@sha256:...".
type ImageRef struct {
	Name   string // repository, including any registry host
	Tag    string
	Digest string
}

// ParseImageRef splits an image reference into name, tag and digest.
func ParseImageRef(s string) ImageRef {
	var r ImageRef
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s, r.Digest = s[:at], s[at+1:]
	}
	slash := strings.LastIndexByte(s, '/')
	if colon := strings.LastIndexByte(s, ':'); colon > slash {
		s, r.Tag = s[:colon], s[colon+1:]
	}
	r.Name = s
	return r
}

// ShortName returns the repository without registry and the implicit
// "library/" prefix, e.g. "docker.io/library/node" -> "node".
func (r ImageRef) ShortName() string {
	n := r.Name
	for _, p := range []string{"docker.io/", "index.docker.io/", "registry-1.docker.io/"} {
		n = strings.TrimPrefix(n, p)
	}
	return strings.TrimPrefix(n, "library/")
}

// String reassembles the reference.
func (r ImageRef) String() string {
	s := r.Name
	if r.Tag != "" {
		s += ":" + r.Tag
	}
	if r.Digest != "" {
		s += "@" + r.Digest
	}
	return s
}
