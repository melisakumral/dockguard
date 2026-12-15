package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/melisakumral/dockguard/internal/report"
	"github.com/melisakumral/dockguard/internal/rules"
	"github.com/melisakumral/dockguard/internal/scan"
)

func init() {
	register(command{
		name:    "lint",
		usage:   "lint [flags] path...",
		summary: "check Dockerfiles and compose files and print a scored report",
		run:     runLint,
	})
}

// stdin lets tests feed "-" input.
var stdin io.Reader = os.Stdin

func runLint(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("lint", stderr)
	format := fs.String("format", "table", "output format: table, json, markdown or sarif")
	out := fs.String("o", "", "write the report to this file instead of standard output")
	kindFlag := fs.String("type", "auto", "file type: auto, dockerfile or compose")
	failOn := fs.String("fail-on", "high", "exit 1 when a finding has this severity or worse (info, low, medium, high, critical, none)")
	minScore := fs.Int("min-score", 0, "exit 1 when any file scores below this (0-100)")
	disable := fs.String("disable", "", "comma-separated rule IDs or names to skip")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) == 0 {
		return errors.New("name at least one Dockerfile, compose file or directory (- reads standard input)")
	}
	f, err := report.ParseFormat(*format)
	if err != nil {
		return err
	}
	kind, err := scan.ParseKind(*kindFlag)
	if err != nil {
		return err
	}
	threshold := rules.Severity(99)
	if !strings.EqualFold(*failOn, "none") {
		if threshold, err = rules.ParseSeverity(*failOn); err != nil {
			return fmt.Errorf("-fail-on: %w", err)
		}
	}
	if *minScore < 0 || *minScore > 100 {
		return errors.New("-min-score must be between 0 and 100")
	}
	opts, err := ruleOptions(*disable)
	if err != nil {
		return err
	}
	results, err := lintPaths(pos, kind, opts)
	if err != nil {
		return err
	}
	w := stdout
	if *out != "" {
		file, err := os.Create(*out) // #nosec G304 -- the user names the report file
		if err != nil {
			return err
		}
		defer func() { _ = file.Close() }()
		w = file
	}
	tool := report.Tool{Name: "dockguard", Version: version, URI: projectURL}
	if err := report.Write(w, f, tool, results); err != nil {
		return err
	}
	return verdict(results, threshold, *minScore, stderr)
}

func lintPaths(pos []string, kind scan.Kind, opts rules.Options) ([]scan.Result, error) {
	var results []scan.Result
	var files []string
	for _, p := range pos {
		if p == "-" {
			data, err := io.ReadAll(stdin)
			if err != nil {
				return nil, err
			}
			results = append(results, scan.Bytes("stdin", data, kind, opts))
			continue
		}
		files = append(files, p)
	}
	if len(files) > 0 {
		expanded, err := scan.Expand(files)
		if err != nil {
			return nil, err
		}
		for _, p := range expanded {
			results = append(results, scan.File(p, kind, opts))
		}
	}
	return results, nil
}

// verdict decides the exit status: parse errors win (2), then policy (1).
func verdict(results []scan.Result, threshold rules.Severity, minScore int, stderr io.Writer) error {
	failed := false
	for _, r := range results {
		if r.Error != "" {
			return exitError{2}
		}
		if r.Score < minScore {
			_, _ = fmt.Fprintf(stderr, "dockguard: %s scores %d, below -min-score %d\n", r.Path, r.Score, minScore)
			failed = true
		}
		if rules.Worst(r.Findings) >= threshold {
			failed = true
		}
	}
	if failed {
		return exitError{1}
	}
	return nil
}
