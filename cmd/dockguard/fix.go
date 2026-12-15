package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/melisakumral/dockguard/internal/fix"
)

func init() {
	register(command{
		name:    "fix",
		usage:   "fix [flags] Dockerfile",
		summary: "print a corrected Dockerfile (or write it with -w / -in-place)",
		run:     runFix,
	})
}

func runFix(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("fix", stderr)
	write := fs.String("w", "", "write the fixed Dockerfile to this new file")
	inPlace := fs.Bool("in-place", false, "overwrite the input, keeping a backup copy")
	suffix := fs.String("backup-suffix", ".bak", "backup suffix used with -in-place")
	force := fs.Bool("force", false, "allow -w to replace an existing file, or -in-place to replace an existing backup")
	showDiff := fs.Bool("diff", false, "print a unified diff instead of the fixed file")
	noHints := fs.Bool("no-hints", false, "do not add '# dockguard' comments for findings that need a manual fix")
	disable := fs.String("disable", "", "comma-separated rule IDs or names to skip")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return errors.New("name exactly one Dockerfile (- reads standard input)")
	}
	if *write != "" && *inPlace {
		return errors.New("-w and -in-place cannot be combined")
	}
	if *inPlace && *suffix == "" {
		return errors.New("-backup-suffix cannot be empty")
	}
	opts, err := ruleOptions(*disable)
	if err != nil {
		return err
	}
	in := pos[0]
	var src []byte
	var mode os.FileMode = 0o644
	if in == "-" {
		if *inPlace {
			return errors.New("-in-place needs a file, not standard input")
		}
		if src, err = io.ReadAll(stdin); err != nil {
			return err
		}
	} else {
		fi, err := os.Stat(in)
		if err != nil {
			return err
		}
		if fi.IsDir() {
			return fmt.Errorf("%s is a directory", in)
		}
		mode = fi.Mode().Perm()
		if src, err = os.ReadFile(in); err != nil { // #nosec G304 -- the user names the file to fix
			return err
		}
	}
	res, err := fix.Dockerfile(src, fix.Options{Rules: opts, Hints: !*noHints})
	if err != nil {
		return err
	}
	orig := strings.Split(strings.ReplaceAll(string(src), "\r\n", "\n"), "\n")
	summary := fmt.Sprintf("dockguard: %d fixed automatically, %d need a manual fix; score %d -> %d",
		len(res.Applied), len(res.Hinted), res.ScoreBefore, res.ScoreAfter)

	switch {
	case *write != "":
		if err := writeNew(in, *write, []byte(res.Text()), mode, *force); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stderr, "%s; wrote %s\n", summary, *write)
	case *inPlace:
		backup := in + *suffix
		if !res.Changed(orig) {
			_, _ = fmt.Fprintf(stderr, "%s; %s already clean, nothing written\n", summary, in)
			break
		}
		if _, err := os.Stat(backup); err == nil && !*force {
			return fmt.Errorf("backup %s already exists (use -force to replace it)", backup)
		}
		if err := os.WriteFile(backup, src, mode); err != nil {
			return err
		}
		if err := os.WriteFile(in, []byte(res.Text()), mode); err != nil {
			return err
		}
		_, _ = fmt.Fprintf(stderr, "%s; updated %s (backup %s)\n", summary, in, backup)
	default:
		_, _ = fmt.Fprintln(stderr, summary)
	}
	if *showDiff {
		name := in
		if in == "-" {
			name = "stdin"
		}
		_, _ = fmt.Fprint(stdout, fix.Diff(orig, res.Lines, name, name+" (fixed)"))
		return nil
	}
	if *write == "" && !*inPlace {
		_, _ = fmt.Fprint(stdout, res.Text())
	}
	return nil
}

// writeNew writes the fixed file without ever replacing the input, and
// replaces another existing file only with force.
func writeNew(in, out string, data []byte, mode os.FileMode, force bool) error {
	if in != "-" {
		a, errA := filepath.Abs(in)
		b, errB := filepath.Abs(out)
		if errA == nil && errB == nil && strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) {
			return errors.New("-w names the input file; use -in-place to overwrite it with a backup")
		}
		if fa, err := os.Stat(in); err == nil {
			if fb, err := os.Stat(out); err == nil && os.SameFile(fa, fb) {
				return errors.New("-w names the input file; use -in-place to overwrite it with a backup")
			}
		}
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(out, flags, mode) // #nosec G304 -- the user names the output file
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists (use -force to replace it)", out)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
