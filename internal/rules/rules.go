// Package rules holds the dockguard rule catalog, the Dockerfile and
// compose checks, and the 0-100 security score.
package rules

import (
	"fmt"
	"sort"
	"strings"
)

// Severity ranks a finding.
type Severity int

// Severities, lowest first.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return severityNames[s]
}

// MarshalText writes the severity name.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText reads a severity name.
func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	*s = v
	return err
}

// ParseSeverity reads a severity name such as "high".
func ParseSeverity(name string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(n, name) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want info, low, medium, high or critical)", name)
}

// Weight is the number of score points a finding of this severity costs.
func (s Severity) Weight() int {
	return [...]int{0, 3, 8, 15, 30}[s]
}

// Target is the kind of file a rule applies to.
type Target string

// Targets.
const (
	Dockerfile Target = "dockerfile"
	Compose    Target = "compose"
)

// FixKind says how much of a finding "dockguard fix" can repair.
type FixKind string

// Fix kinds.
const (
	FixAuto   FixKind = "auto"   // rewritten in place
	FixManual FixKind = "manual" // a hint comment is added
)

// Rule describes one check.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Target      Target   `json:"target"`
	Fix         FixKind  `json:"fix"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation"`
	Tags        []string `json:"tags"`
}

// Edit replaces the physical lines Start..End (1-based, inclusive) with
// Lines. End == Start-1 inserts before Start.
type Edit struct {
	Start int
	End   int
	Lines []string
}

// Finding is one problem in one file.
type Finding struct {
	RuleID     string   `json:"rule"`
	Title      string   `json:"title"`
	Severity   Severity `json:"severity"`
	Message    string   `json:"message"`
	File       string   `json:"file"`
	Line       int      `json:"line"`
	EndLine    int      `json:"endLine"`
	Service    string   `json:"service,omitempty"`
	Evidence   string   `json:"evidence,omitempty"`
	Suggestion string   `json:"suggestion,omitempty"`
	Fixable    bool     `json:"fixable"`
	Edit       *Edit    `json:"-"`
}

// Options tunes a check run.
type Options struct {
	Disabled map[string]bool // rule IDs to skip
}

func (o Options) enabled(id string) bool { return !o.Disabled[id] }

// All returns the rule catalog ordered by ID.
func All() []Rule {
	out := make([]Rule, len(catalog))
	copy(out, catalog)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get finds a rule by ID or name.
func Get(id string) (Rule, bool) {
	for _, r := range catalog {
		if strings.EqualFold(r.ID, id) || strings.EqualFold(r.Name, id) {
			return r, true
		}
	}
	return Rule{}, false
}

// newFinding fills the rule fields of a finding.
func newFinding(id string, line, end int, msg string) Finding {
	r, ok := Get(id)
	if !ok {
		panic("rules: unknown rule " + id)
	}
	if end < line {
		end = line
	}
	return Finding{RuleID: r.ID, Title: r.Title, Severity: r.Severity, Message: msg, Line: line, EndLine: end}
}

// SortFindings orders findings by file, line, then severity (worst first).
func SortFindings(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		return a.RuleID < b.RuleID
	})
}

// Score turns findings into a 0-100 score. Each finding costs its
// severity weight; repeats of the same rule cost half, and one rule never
// costs more than twice its weight.
func Score(fs []Finding) int {
	spent := map[string]int{}
	total := 0
	for _, f := range fs {
		w := f.Severity.Weight()
		cost := w
		if spent[f.RuleID] > 0 {
			cost = (w + 1) / 2
		}
		if limit := 2 * w; spent[f.RuleID]+cost > limit {
			cost = limit - spent[f.RuleID]
		}
		spent[f.RuleID] += cost
		total += cost
	}
	if total > 100 {
		return 0
	}
	return 100 - total
}

// Grade maps a score to a letter.
func Grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 75:
		return "B"
	case score >= 60:
		return "C"
	case score >= 40:
		return "D"
	}
	return "F"
}

// Counts tallies findings per severity name.
func Counts(fs []Finding) map[string]int {
	out := map[string]int{}
	for _, n := range severityNames {
		out[n] = 0
	}
	for _, f := range fs {
		out[f.Severity.String()]++
	}
	return out
}

// Worst returns the highest severity in fs, or -1 when fs is empty.
func Worst(fs []Finding) Severity {
	w := Severity(-1)
	for _, f := range fs {
		if f.Severity > w {
			w = f.Severity
		}
	}
	return w
}
