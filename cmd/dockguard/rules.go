package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/melisakumral/dockguard/internal/report"
	"github.com/melisakumral/dockguard/internal/rules"
)

func init() {
	register(command{
		name:    "rules",
		usage:   "rules [flags] [rule-id]",
		summary: "list the rule catalog, or explain one rule",
		run:     runRules,
	})
}

func runRules(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("rules", stderr)
	format := fs.String("format", "table", "output format: table, json or markdown")
	target := fs.String("target", "", "only rules for dockerfile or compose")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	f, err := report.ParseFormat(*format)
	if err != nil {
		return err
	}
	if len(pos) == 1 {
		r, ok := rules.Get(pos[0])
		if !ok {
			return fmt.Errorf("unknown rule %q", pos[0])
		}
		if f != report.Table {
			return report.WriteRules(stdout, f, []rules.Rule{r})
		}
		_, _ = fmt.Fprintf(stdout, "%s  %s  (%s, %s, fix: %s)\n\n%s\n\n%s\n\nFix: %s\n\nTags: %s\n",
			r.ID, r.Title, r.Target, r.Severity, r.Fix, r.Name, wrap(r.Description, 76), wrap(r.Remediation, 76), strings.Join(r.Tags, ", "))
		return nil
	}
	if len(pos) > 1 {
		return fmt.Errorf("name at most one rule")
	}
	var list []rules.Rule
	for _, r := range rules.All() {
		if *target == "" || strings.EqualFold(string(r.Target), *target) {
			list = append(list, r)
		}
	}
	if len(list) == 0 {
		return fmt.Errorf("-target %q matches no rules (want dockerfile or compose)", *target)
	}
	return report.WriteRules(stdout, f, list)
}

// wrap breaks text into lines of at most width characters.
func wrap(s string, width int) string {
	var b strings.Builder
	n := 0
	for _, w := range strings.Fields(s) {
		if n > 0 && n+1+len(w) > width {
			b.WriteByte('\n')
			n = 0
		} else if n > 0 {
			b.WriteByte(' ')
			n++
		}
		b.WriteString(w)
		n += len(w)
	}
	return b.String()
}
