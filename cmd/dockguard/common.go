package main

import (
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/melisakumral/dockguard/internal/rules"
)

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

// parseArgs parses flags that may appear before, between or after the
// positional arguments, which flag.Parse alone does not allow. A lone "--"
// ends flag parsing.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if rest[0] == "--" {
			return append(pos, rest[1:]...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// ruleOptions turns "-disable DG103,missing-healthcheck" into options.
func ruleOptions(disable string) (rules.Options, error) {
	opts := rules.Options{Disabled: map[string]bool{}}
	for _, part := range strings.Split(disable, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		r, ok := rules.Get(part)
		if !ok {
			return opts, fmt.Errorf("-disable: unknown rule %q (see 'dockguard rules')", part)
		}
		opts.Disabled[r.ID] = true
	}
	return opts, nil
}
