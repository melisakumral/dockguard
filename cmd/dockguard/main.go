// Command dockguard reads Dockerfiles and docker-compose files, finds
// security mistakes, scores them from 0 to 100 and proposes fixes.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const projectURL = "https://github.com/melisakumral/dockguard"

type command struct {
	name    string
	usage   string
	summary string
	run     func(args []string, stdout, stderr io.Writer) error
}

var commands = map[string]command{}

func register(c command) { commands[c.name] = c }

// exitError carries a specific exit status out of a command.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "-help" || args[0] == "--help" || args[0] == "help" {
		usage(stdout)
		return 0
	}
	if args[0] == "version" || args[0] == "-version" || args[0] == "--version" {
		_, _ = fmt.Fprintln(stdout, "dockguard", version)
		return 0
	}
	c, ok := commands[args[0]]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "dockguard: unknown command %q\n\n", args[0])
		usage(stderr)
		return 2
	}
	err := c.run(args[1:], stdout, stderr)
	var ee exitError
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		return 0
	case errors.As(err, &ee):
		return ee.code
	}
	_, _ = fmt.Fprintf(stderr, "dockguard %s: %v\n", c.name, err)
	return 2
}

func usage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "dockguard - find security mistakes in Dockerfiles and compose files")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Usage:")
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		_, _ = fmt.Fprintf(w, "  dockguard %-34s %s\n", commands[n].usage, commands[n].summary)
	}
	_, _ = fmt.Fprintf(w, "  dockguard %-34s %s\n", "version", "print the version")
	_, _ = fmt.Fprintln(w)
	_, _ = fmt.Fprintln(w, "Run 'dockguard <command> -h' for the flags of a command.")
	_, _ = fmt.Fprintln(w, "Exit status: 0 clean, 1 findings at or above -fail-on or score below -min-score, 2 usage or parse error.")
}
