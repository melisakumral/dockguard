// Package scan finds Dockerfiles and compose files, works out which is
// which, and runs the matching rules over them.
package scan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/melisakumral/dockguard/internal/compose"
	"github.com/melisakumral/dockguard/internal/dockerfile"
	"github.com/melisakumral/dockguard/internal/rules"
)

// Kind is the type of file being linted.
type Kind string

// Kinds. Auto lets Detect decide.
const (
	Auto       Kind = ""
	Dockerfile Kind = "dockerfile"
	Compose    Kind = "compose"
)

// ParseKind reads a -type flag value.
func ParseKind(s string) (Kind, error) {
	switch strings.ToLower(s) {
	case "", "auto":
		return Auto, nil
	case "dockerfile", "docker":
		return Dockerfile, nil
	case "compose", "docker-compose":
		return Compose, nil
	}
	return Auto, fmt.Errorf("unknown file type %q (want auto, dockerfile or compose)", s)
}

// Result is the outcome for one file.
type Result struct {
	Path       string           `json:"path"`
	Kind       Kind             `json:"kind"`
	Score      int              `json:"score"`
	Grade      string           `json:"grade"`
	Counts     map[string]int   `json:"counts"`
	Findings   []rules.Finding  `json:"findings"`
	Error      string           `json:"error,omitempty"`
	Dockerfile *dockerfile.File `json:"-"`
	Compose    *compose.File    `json:"-"`
}

// NameKind classifies a file by its name alone.
func NameKind(path string) Kind {
	base := strings.ToLower(filepath.Base(path))
	switch {
	case base == "dockerfile", base == "containerfile",
		strings.HasPrefix(base, "dockerfile."), strings.HasSuffix(base, ".dockerfile"),
		strings.HasPrefix(base, "containerfile."):
		return Dockerfile
	}
	ext := filepath.Ext(base)
	if ext == ".yml" || ext == ".yaml" || ext == ".json" {
		stem := strings.TrimSuffix(base, ext)
		if strings.HasPrefix(stem, "docker-compose") || strings.HasPrefix(stem, "compose") {
			return Compose
		}
	}
	return Auto
}

// Detect classifies a file by name, then by content.
func Detect(path string, data []byte) Kind {
	if k := NameKind(path); k != Auto {
		return k
	}
	if compose.LooksLikeCompose(data) {
		return Compose
	}
	return Dockerfile
}

// File reads and checks one file.
func File(path string, kind Kind, opts rules.Options) Result {
	data, err := os.ReadFile(path) // #nosec G304 -- the user names the files to lint
	if err != nil {
		return Result{Path: path, Kind: kind, Error: err.Error(), Counts: rules.Counts(nil)}
	}
	return Bytes(path, data, kind, opts)
}

// Bytes checks file content that was already read.
func Bytes(path string, data []byte, kind Kind, opts rules.Options) Result {
	if kind == Auto {
		kind = Detect(path, data)
	}
	r := Result{Path: path, Kind: kind}
	switch kind {
	case Compose:
		f, err := compose.ParseBytes(data)
		if err != nil {
			r.Error = err.Error()
			break
		}
		f.Path = path
		r.Compose = f
		r.Findings = rules.CheckCompose(f, opts)
	default:
		f, err := dockerfile.ParseBytes(data)
		if err != nil {
			r.Error = err.Error()
			break
		}
		f.Path = path
		r.Dockerfile = f
		r.Findings = rules.CheckDockerfile(f, opts)
	}
	if r.Findings == nil {
		r.Findings = []rules.Finding{}
	}
	r.Score = rules.Score(r.Findings)
	if r.Error != "" {
		r.Score = 0
	}
	r.Grade = rules.Grade(r.Score)
	r.Counts = rules.Counts(r.Findings)
	return r
}

// skipDirs are never descended into when a directory is given.
var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "dist": true}

// Expand turns the command-line arguments into a list of files. A
// directory contributes every Dockerfile and compose file below it.
func Expand(args []string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, a := range args {
		fi, err := os.Stat(a)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			add(a)
			continue
		}
		var found []string
		err = filepath.WalkDir(a, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != a && skipDirs[d.Name()] {
					return filepath.SkipDir
				}
				return nil
			}
			if NameKind(p) != Auto {
				found = append(found, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if len(found) == 0 {
			return nil, fmt.Errorf("%s: no Dockerfile or compose file found", a)
		}
		sort.Strings(found)
		for _, p := range found {
			add(p)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no files to lint")
	}
	return out, nil
}

// Summary totals a set of results.
type Summary struct {
	Files    int            `json:"files"`
	Findings int            `json:"findings"`
	Counts   map[string]int `json:"counts"`
	MinScore int            `json:"minScore"`
	Errors   int            `json:"errors"`
}

// Summarize totals the results.
func Summarize(rs []Result) Summary {
	s := Summary{Files: len(rs), Counts: rules.Counts(nil), MinScore: 100}
	for _, r := range rs {
		s.Findings += len(r.Findings)
		for k, v := range r.Counts {
			s.Counts[k] += v
		}
		if r.Score < s.MinScore {
			s.MinScore = r.Score
		}
		if r.Error != "" {
			s.Errors++
		}
	}
	if len(rs) == 0 {
		s.MinScore = 0
	}
	return s
}
