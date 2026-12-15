package server

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/melisakumral/dockguard/internal/compose"
	"github.com/melisakumral/dockguard/internal/fix"
	"github.com/melisakumral/dockguard/internal/rules"
	"github.com/melisakumral/dockguard/internal/scan"
)

// State is everything the dashboard renders.
type State struct {
	Version     int            `json:"version"`
	GeneratedAt time.Time      `json:"generatedAt"`
	Files       []FileView     `json:"files"`
	Summary     scan.Summary   `json:"summary"`
	Rules       []rules.Rule   `json:"rules"`
	RuleHits    map[string]int `json:"ruleHits"`
}

// FileView is one linted file with its layer stack or services.
type FileView struct {
	scan.Result
	Layers   []Layer       `json:"layers,omitempty"`
	Stages   []StageView   `json:"stages,omitempty"`
	Services []ServiceView `json:"services,omitempty"`
	Fix      *FixView      `json:"fix,omitempty"`
}

// Layer is one Dockerfile instruction drawn as a block in the stack.
type Layer struct {
	Index    int      `json:"index"`
	Stage    int      `json:"stage"`
	Line     int      `json:"line"`
	EndLine  int      `json:"endLine"`
	Cmd      string   `json:"cmd"`
	Text     string   `json:"text"`
	Severity string   `json:"severity,omitempty"`
	Rules    []string `json:"rules,omitempty"`
}

// StageView describes one build stage.
type StageView struct {
	Index int    `json:"index"`
	Name  string `json:"name"`
	Image string `json:"image"`
	Line  int    `json:"line"`
	Final bool   `json:"final"`
}

// ServiceView is the security posture of one compose service.
type ServiceView struct {
	Name        string   `json:"name"`
	Line        int      `json:"line"`
	Image       string   `json:"image"`
	Build       bool     `json:"build"`
	Ports       []string `json:"ports"`
	Volumes     []string `json:"volumes"`
	CapAdd      []string `json:"capAdd"`
	Privileged  bool     `json:"privileged"`
	NetworkMode string   `json:"networkMode"`
	User        string   `json:"user"`
	ReadOnly    bool     `json:"readOnly"`
	NoNewPrivs  bool     `json:"noNewPrivileges"`
	CapDropAll  bool     `json:"capDropAll"`
	Findings    int      `json:"findings"`
	Worst       string   `json:"worst,omitempty"`
	Score       int      `json:"score"`
	Rules       []string `json:"rules"`
}

// FixView previews what "dockguard fix" would change.
type FixView struct {
	ScoreAfter int    `json:"scoreAfter"`
	Applied    int    `json:"applied"`
	Hinted     int    `json:"hinted"`
	Diff       string `json:"diff"`
}

const maxLayerText = 220

// BuildState lints the files and assembles the dashboard state.
func BuildState(paths []string, kind scan.Kind, opts rules.Options) State {
	st := State{GeneratedAt: time.Now().UTC(), Rules: rules.All(), RuleHits: map[string]int{}}
	var results []scan.Result
	for _, p := range paths {
		r := scan.File(p, kind, opts)
		results = append(results, r)
		fv := FileView{Result: r}
		switch {
		case r.Dockerfile != nil:
			fv.Layers, fv.Stages = layers(r)
			fv.Fix = fixPreview(p, opts)
		case r.Compose != nil:
			fv.Services = services(r.Compose, r.Findings)
		}
		for _, f := range r.Findings {
			st.RuleHits[f.RuleID]++
		}
		st.Files = append(st.Files, fv)
	}
	if st.Files == nil {
		st.Files = []FileView{}
	}
	st.Summary = scan.Summarize(results)
	return st
}

func layers(r scan.Result) ([]Layer, []StageView) {
	f := r.Dockerfile
	byLine := map[int][]rules.Finding{}
	for _, fd := range r.Findings {
		byLine[fd.Line] = append(byLine[fd.Line], fd)
	}
	var out []Layer
	for i, in := range f.Instructions {
		text := strings.Join(f.Lines[in.StartLine-1:in.EndLine], "\n")
		text = rules.Redact(text)
		if len(text) > maxLayerText {
			text = text[:maxLayerText-3] + "..."
		}
		l := Layer{Index: i, Stage: in.Stage, Line: in.StartLine, EndLine: in.EndLine, Cmd: in.Cmd, Text: text}
		worst := rules.Worst(byLine[in.StartLine])
		if worst >= 0 {
			l.Severity = worst.String()
		}
		for _, fd := range byLine[in.StartLine] {
			l.Rules = append(l.Rules, fd.RuleID)
		}
		out = append(out, l)
	}
	var stages []StageView
	for _, s := range f.Stages {
		stages = append(stages, StageView{Index: s.Index, Name: s.Name, Image: s.Image, Line: s.From.StartLine, Final: s == f.Final()})
	}
	return out, stages
}

func fixPreview(path string, opts rules.Options) *FixView {
	src, err := os.ReadFile(path) // #nosec G304 -- one of the files the user asked to watch
	if err != nil {
		return nil
	}
	res, err := fix.Dockerfile(src, fix.Options{Rules: opts, Hints: true})
	if err != nil {
		return nil
	}
	orig := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	diff := fix.Diff(redactAll(orig), redactAll(res.Lines), path, path+" (fixed)")
	return &FixView{ScoreAfter: res.ScoreAfter, Applied: len(res.Applied), Hinted: len(res.Hinted), Diff: diff}
}

func redactAll(lines []string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = rules.Redact(l)
	}
	return out
}

func services(f *compose.File, findings []rules.Finding) []ServiceView {
	per := map[string][]rules.Finding{}
	for _, fd := range findings {
		per[fd.Service] = append(per[fd.Service], fd)
	}
	var out []ServiceView
	for _, s := range f.Services {
		v := ServiceView{
			Name:        s.Name,
			Line:        s.Line,
			Image:       s.Image.Value,
			Build:       s.Build,
			Privileged:  s.Privileged.On,
			NetworkMode: s.NetworkMode.Value,
			User:        s.User.Value,
			ReadOnly:    s.ReadOnly.On,
			Ports:       []string{},
			Volumes:     []string{},
			CapAdd:      []string{},
			Rules:       []string{},
		}
		for _, p := range s.Ports {
			v.Ports = append(v.Ports, p.Raw)
		}
		for _, vol := range s.Volumes {
			v.Volumes = append(v.Volumes, vol.Raw)
		}
		for _, c := range s.CapAdd {
			v.CapAdd = append(v.CapAdd, c.Value)
		}
		for _, o := range s.SecurityOpt {
			if strings.HasPrefix(strings.ToLower(o.Value), "no-new-privileges") && !strings.HasSuffix(o.Value, "false") {
				v.NoNewPrivs = true
			}
		}
		for _, d := range s.CapDrop {
			if strings.EqualFold(d.Value, "ALL") {
				v.CapDropAll = true
			}
		}
		fs := per[s.Name]
		v.Findings = len(fs)
		if w := rules.Worst(fs); w >= 0 {
			v.Worst = w.String()
		}
		v.Score = rules.Score(fs)
		seen := map[string]bool{}
		for _, fd := range fs {
			if !seen[fd.RuleID] {
				seen[fd.RuleID] = true
				v.Rules = append(v.Rules, fd.RuleID)
			}
		}
		sort.Strings(v.Rules)
		out = append(out, v)
	}
	return out
}

// stamp fingerprints the watched files so the poller notices edits.
func stamp(paths []string) string {
	var b strings.Builder
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			fmt.Fprintf(&b, "%s:missing;", p)
			continue
		}
		fmt.Fprintf(&b, "%s:%d:%d;", p, fi.ModTime().UnixNano(), fi.Size())
	}
	return b.String()
}
