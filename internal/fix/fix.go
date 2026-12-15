// Package fix rewrites a Dockerfile with the automatic repairs the rules
// propose and leaves hint comments for the findings that need a human.
package fix

import (
	"fmt"
	"sort"
	"strings"

	"github.com/melisakumral/dockguard/internal/dockerfile"
	"github.com/melisakumral/dockguard/internal/rules"
)

// maxPasses bounds the fix loop; each pass re-parses and re-checks.
const maxPasses = 8

// HintPrefix starts every comment the fixer adds.
const HintPrefix = "# dockguard "

// Result is the outcome of fixing one Dockerfile.
type Result struct {
	Lines       []string        // the fixed file
	Applied     []rules.Finding // findings repaired automatically
	Hinted      []rules.Finding // findings that got a hint comment
	Remaining   []rules.Finding // findings left in the fixed file
	ScoreBefore int
	ScoreAfter  int
	Passes      int
}

// Text returns the fixed file with a trailing newline.
func (r *Result) Text() string {
	if len(r.Lines) == 0 {
		return ""
	}
	return strings.Join(r.Lines, "\n") + "\n"
}

// Changed reports whether the fix altered the file.
func (r *Result) Changed(original []string) bool {
	return strings.Join(trimEnd(original), "\n") != strings.Join(trimEnd(r.Lines), "\n")
}

func trimEnd(lines []string) []string {
	for len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// Options tunes the fixer.
type Options struct {
	Rules rules.Options
	Hints bool // add "# dockguard DGxxx: ..." comments for manual findings
}

// Dockerfile fixes Dockerfile source.
func Dockerfile(src []byte, opts Options) (*Result, error) {
	f, err := dockerfile.ParseBytes(src)
	if err != nil {
		return nil, err
	}
	before := rules.CheckDockerfile(f, opts.Rules)
	res := &Result{ScoreBefore: rules.Score(before)}
	lines := append([]string(nil), f.Lines...)
	for res.Passes < maxPasses {
		cur, err := dockerfile.ParseBytes([]byte(strings.Join(lines, "\n")))
		if err != nil {
			return nil, fmt.Errorf("fix pass %d produced an unparsable file: %w", res.Passes+1, err)
		}
		var edits []rules.Edit
		var owners []rules.Finding
		for _, fd := range rules.CheckDockerfile(cur, opts.Rules) {
			if fd.Fixable && fd.Edit != nil {
				edits = append(edits, *fd.Edit)
				owners = append(owners, fd)
			}
		}
		if len(edits) == 0 {
			break
		}
		var applied []int
		lines, applied = Apply(lines, edits)
		for _, i := range applied {
			res.Applied = append(res.Applied, owners[i])
		}
		res.Passes++
		if len(applied) == 0 {
			break
		}
	}
	final, err := dockerfile.ParseBytes([]byte(strings.Join(lines, "\n")))
	if err != nil {
		return nil, err
	}
	remaining := rules.CheckDockerfile(final, opts.Rules)
	if opts.Hints {
		var hints []rules.Edit
		for _, fd := range remaining {
			if fd.Fixable || fd.Severity == rules.Info || hasHint(lines, fd) {
				continue
			}
			hints = append(hints, rules.Edit{Start: fd.Line, End: fd.Line - 1, Lines: []string{hintLine(fd)}})
			res.Hinted = append(res.Hinted, fd)
		}
		// Apply inserts the last edit of a position first; reverse so the
		// hints for one instruction read in rule order.
		for i, j := 0, len(hints)-1; i < j; i, j = i+1, j-1 {
			hints[i], hints[j] = hints[j], hints[i]
		}
		lines, _ = Apply(lines, hints)
	}
	res.Lines = lines
	res.Remaining = remaining
	res.ScoreAfter = rules.Score(remaining)
	return res, nil
}

func hintLine(fd rules.Finding) string {
	s := fd.Suggestion
	if s == "" {
		r, _ := rules.Get(fd.RuleID)
		s = r.Remediation
	}
	s = strings.ReplaceAll(s, "\n", " ")
	return fmt.Sprintf("%s%s: %s -> %s", HintPrefix, fd.RuleID, fd.Title, s)
}

// hasHint reports whether a hint for the finding's rule already sits in
// the comment block directly above the instruction, which keeps the fixer
// idempotent.
func hasHint(lines []string, fd rules.Finding) bool {
	tag := HintPrefix + fd.RuleID + ":"
	for i := fd.Line - 2; i >= 0; i-- {
		t := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(t, "#") {
			return false
		}
		if strings.HasPrefix(t, tag) {
			return true
		}
	}
	return false
}

// Apply performs non-overlapping edits and returns the new lines and the
// indexes of the edits that were applied. Overlapping edits are skipped
// and picked up by the next pass.
func Apply(lines []string, edits []rules.Edit) ([]string, []int) {
	order := make([]int, len(edits))
	for i := range order {
		order[i] = i
	}
	// Bottom-up keeps the line numbers of earlier edits valid. For one
	// position, replacements go before insertions so an insertion lands in
	// front of the replaced block.
	sort.SliceStable(order, func(a, b int) bool {
		ea, eb := edits[order[a]], edits[order[b]]
		if ea.Start != eb.Start {
			return ea.Start > eb.Start
		}
		return ea.End > eb.End
	})
	out := append([]string(nil), lines...)
	var taken []rules.Edit
	var applied []int
	for _, i := range order {
		e := edits[i]
		if e.Start < 1 || e.Start > len(lines)+1 || e.End > len(lines) || e.End < e.Start-1 {
			continue
		}
		if clashes(e, taken) {
			continue
		}
		taken = append(taken, e)
		tail := append([]string(nil), out[e.End:]...)
		out = append(append(out[:e.Start-1], e.Lines...), tail...)
		applied = append(applied, i)
	}
	sort.Ints(applied)
	return out, applied
}

// clashes reports whether e touches lines another applied edit changed.
// An insertion clashes only with a replacement that strictly contains its
// position; insertions never clash with each other.
func clashes(e rules.Edit, taken []rules.Edit) bool {
	ins := e.End < e.Start
	for _, t := range taken {
		tIns := t.End < t.Start
		switch {
		case ins && tIns:
		case ins:
			if t.Start < e.Start && e.Start <= t.End {
				return true
			}
		case tIns:
			if e.Start < t.Start && t.Start <= e.End {
				return true
			}
		default:
			if e.Start <= t.End && t.Start <= e.End {
				return true
			}
		}
	}
	return false
}
