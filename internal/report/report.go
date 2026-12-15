// Package report renders lint results as a table, JSON, Markdown or
// SARIF 2.1.0.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/melisakumral/dockguard/internal/rules"
	"github.com/melisakumral/dockguard/internal/scan"
)

// Format is an output format.
type Format string

// Formats.
const (
	Table    Format = "table"
	JSON     Format = "json"
	Markdown Format = "markdown"
	SARIF    Format = "sarif"
)

// ParseFormat reads a -format flag value.
func ParseFormat(s string) (Format, error) {
	switch strings.ToLower(s) {
	case "", "table", "text":
		return Table, nil
	case "json":
		return JSON, nil
	case "markdown", "md":
		return Markdown, nil
	case "sarif":
		return SARIF, nil
	}
	return "", fmt.Errorf("unknown format %q (want table, json, markdown or sarif)", s)
}

// Tool identifies the program in JSON and SARIF output.
type Tool struct {
	Name    string
	Version string
	URI     string
}

// Write renders results in the given format.
func Write(w io.Writer, f Format, tool Tool, rs []scan.Result) error {
	switch f {
	case JSON:
		return writeJSON(w, tool, rs)
	case Markdown:
		return writeMarkdown(w, rs)
	case SARIF:
		return writeSARIF(w, tool, rs)
	}
	return writeTable(w, rs)
}

func plural(n int, word string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, word)
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func countLine(c map[string]int) string {
	var parts []string
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if c[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c[s], s))
		}
	}
	if len(parts) == 0 {
		return "clean"
	}
	return strings.Join(parts, ", ")
}

func writeTable(w io.Writer, rs []scan.Result) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for i, r := range rs {
		if i > 0 {
			_, _ = fmt.Fprintln(tw)
		}
		if r.Error != "" {
			_, _ = fmt.Fprintf(tw, "%s  error: %s\n", r.Path, r.Error)
			continue
		}
		_, _ = fmt.Fprintf(tw, "%s  [%s]  score %d/100 (%s)  %s\n", r.Path, r.Kind, r.Score, r.Grade, plural(len(r.Findings), "finding"))
		if len(r.Findings) == 0 {
			continue
		}
		_, _ = fmt.Fprintln(tw, "  SEVERITY\tRULE\tLINE\tFINDING")
		for _, f := range r.Findings {
			where := fmt.Sprint(f.Line)
			msg := f.Title + ": " + f.Message
			if f.Service != "" {
				msg = "[" + f.Service + "] " + msg
			}
			_, _ = fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", f.Severity, f.RuleID, where, msg)
			if f.Suggestion != "" {
				tag := "suggest"
				if f.Fixable {
					tag = "fix"
				}
				_, _ = fmt.Fprintf(tw, "  \t\t\t%s: %s\n", tag, oneLine(f.Suggestion))
			}
		}
	}
	s := scan.Summarize(rs)
	_, _ = fmt.Fprintf(tw, "\n%s, %s (%s); lowest score %d\n", plural(s.Files, "file"), plural(s.Findings, "finding"), countLine(s.Counts), s.MinScore)
	return tw.Flush()
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " | ")
	if len(s) > 140 {
		s = s[:137] + "..."
	}
	return s
}

type jsonDoc struct {
	Tool    string        `json:"tool"`
	Version string        `json:"version"`
	Files   []scan.Result `json:"files"`
	Summary scan.Summary  `json:"summary"`
}

func writeJSON(w io.Writer, tool Tool, rs []scan.Result) error {
	if rs == nil {
		rs = []scan.Result{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonDoc{Tool: tool.Name, Version: tool.Version, Files: rs, Summary: scan.Summarize(rs)})
}

func mdEscape(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	return strings.ReplaceAll(s, "\n", " ")
}

func writeMarkdown(w io.Writer, rs []scan.Result) error {
	s := scan.Summarize(rs)
	_, _ = fmt.Fprintf(w, "# dockguard report\n\n%s, %s (%s). Lowest score: **%d/100**.\n\n", plural(s.Files, "file"), plural(s.Findings, "finding"), countLine(s.Counts), s.MinScore)
	_, _ = fmt.Fprintln(w, "| File | Type | Score | Grade | Findings |")
	_, _ = fmt.Fprintln(w, "|---|---|---:|:---:|---|")
	for _, r := range rs {
		_, _ = fmt.Fprintf(w, "| `%s` | %s | %d | %s | %s |\n", r.Path, r.Kind, r.Score, r.Grade, countLine(r.Counts))
	}
	for _, r := range rs {
		_, _ = fmt.Fprintf(w, "\n## `%s`\n\n", r.Path)
		if r.Error != "" {
			_, _ = fmt.Fprintf(w, "Could not be read: %s\n", mdEscape(r.Error))
			continue
		}
		if len(r.Findings) == 0 {
			_, _ = fmt.Fprintln(w, "No findings.")
			continue
		}
		_, _ = fmt.Fprintln(w, "| Severity | Rule | Line | Finding | Suggested fix |")
		_, _ = fmt.Fprintln(w, "|---|---|---:|---|---|")
		for _, f := range r.Findings {
			msg := f.Title + ": " + f.Message
			if f.Service != "" {
				msg = "`" + f.Service + "` " + msg
			}
			sugg := ""
			if f.Suggestion != "" {
				sugg = "`" + strings.ReplaceAll(mdEscape(f.Suggestion), "`", "'") + "`"
			}
			_, _ = fmt.Fprintf(w, "| %s | %s | %d | %s | %s |\n", f.Severity, f.RuleID, f.Line, mdEscape(msg), sugg)
		}
	}
	return nil
}

// WriteRules renders the rule catalog.
func WriteRules(w io.Writer, f Format, list []rules.Rule) error {
	switch f {
	case JSON, SARIF:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	case Markdown:
		_, _ = fmt.Fprintln(w, "| ID | Name | Target | Severity | Fix | Title |")
		_, _ = fmt.Fprintln(w, "|---|---|---|---|---|---|")
		for _, r := range list {
			_, _ = fmt.Fprintf(w, "| %s | `%s` | %s | %s | %s | %s |\n", r.ID, r.Name, r.Target, r.Severity, r.Fix, mdEscape(r.Title))
		}
		return nil
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tNAME\tTARGET\tSEVERITY\tFIX\tTITLE")
	for _, r := range list {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Name, r.Target, r.Severity, r.Fix, r.Title)
	}
	return tw.Flush()
}
