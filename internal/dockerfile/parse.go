// Package dockerfile reads Dockerfiles without a Docker daemon: parser
// directives, line continuations, heredocs, multi-stage builds and basic
// ARG/ENV expansion.
package dockerfile

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Flag is a "--name=value" option written before an instruction's arguments.
type Flag struct {
	Name  string
	Value string
}

// Heredoc is an inline document such as "RUN <<EOF ... EOF".
type Heredoc struct {
	Name      string
	Body      string
	StripTabs bool // "<<-EOF"
	Quoted    bool // "<<'EOF'" or "<<\"EOF\"": no expansion
}

// Instruction is one Dockerfile instruction, continuations joined.
type Instruction struct {
	Cmd       string    // upper-case keyword, e.g. RUN
	Args      string    // everything after the keyword, continuations joined
	Rest      string    // Args without the leading flags
	Flags     []Flag    // leading --flags
	JSON      []string  // exec-form arguments when Rest is a JSON array
	IsJSON    bool      // Rest is a JSON string array
	Heredocs  []Heredoc // inline documents
	StartLine int       // first physical line, 1-based
	EndLine   int       // last physical line, 1-based
	Stage     int       // stage index; -1 for ARGs before the first FROM
}

// Flag returns the value of the first flag with the given name.
func (in *Instruction) Flag(name string) (string, bool) {
	for _, f := range in.Flags {
		if f.Name == name {
			return f.Value, true
		}
	}
	return "", false
}

// FlagValues returns every value of a repeatable flag such as --mount.
func (in *Instruction) FlagValues(name string) []string {
	var out []string
	for _, f := range in.Flags {
		if f.Name == name {
			out = append(out, f.Value)
		}
	}
	return out
}

// Script returns the shell text the instruction runs: its arguments and the
// body of every heredoc.
func (in *Instruction) Script() string {
	if len(in.Heredocs) == 0 {
		return in.Rest
	}
	var b strings.Builder
	b.WriteString(in.Rest)
	for _, h := range in.Heredocs {
		b.WriteByte('\n')
		b.WriteString(h.Body)
	}
	return b.String()
}

// File is a parsed Dockerfile.
type File struct {
	Path         string
	Directives   map[string]string // syntax, escape, check
	Escape       byte
	Lines        []string // physical lines, without line endings
	Instructions []*Instruction
	Global       []*Instruction // ARGs declared before the first FROM
	Stages       []*Stage
}

// Final returns the last build stage, or nil when there is no FROM.
func (f *File) Final() *Stage {
	if len(f.Stages) == 0 {
		return nil
	}
	return f.Stages[len(f.Stages)-1]
}

// knownDirectives are the parser directives BuildKit understands.
var knownDirectives = map[string]bool{"syntax": true, "escape": true, "check": true}

var directiveRe = regexp.MustCompile(`^#\s*([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(.*?)\s*$`)

var heredocRe = regexp.MustCompile(`<<(-?)(["']?)([A-Za-z_][A-Za-z0-9_]*)(["']?)`)

// heredocCommands are the instructions that accept heredocs.
var heredocCommands = map[string]bool{"RUN": true, "COPY": true, "ADD": true}

// ParseFile reads and parses the Dockerfile at path.
func ParseFile(path string) (*File, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the user names the file to lint
	if err != nil {
		return nil, err
	}
	f, err := ParseBytes(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	f.Path = path
	return f, nil
}

// Parse reads a Dockerfile from r.
func Parse(r io.Reader) (*File, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return ParseBytes(data)
}

// ParseBytes parses Dockerfile source.
func ParseBytes(data []byte) (*File, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		lines = append(lines, strings.TrimSuffix(sc.Text(), "\r"))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	f := &File{Directives: map[string]string{}, Escape: '\\', Lines: lines}
	i := f.readDirectives()
	for i < len(lines) {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			i++
			continue
		}
		in, next, err := f.readInstruction(i)
		if err != nil {
			return nil, err
		}
		f.Instructions = append(f.Instructions, in)
		i = next
	}
	if err := f.buildStages(); err != nil {
		return nil, err
	}
	return f, nil
}

// readDirectives consumes the parser directives at the top of the file and
// returns the index of the first line after them.
func (f *File) readDirectives() int {
	i := 0
	for ; i < len(f.Lines); i++ {
		m := directiveRe.FindStringSubmatch(strings.TrimSpace(f.Lines[i]))
		if m == nil {
			break
		}
		key := strings.ToLower(m[1])
		if !knownDirectives[key] {
			break
		}
		if _, dup := f.Directives[key]; dup {
			break
		}
		f.Directives[key] = m[2]
		if key == "escape" && (m[2] == "`" || m[2] == `\`) {
			f.Escape = m[2][0]
		}
	}
	return i
}

// continues reports whether a physical line ends with the escape character.
func (f *File) continues(line string) (string, bool) {
	t := strings.TrimRight(line, " \t")
	if t != "" && t[len(t)-1] == f.Escape {
		return t[:len(t)-1], true
	}
	return line, false
}

func (f *File) readInstruction(start int) (*Instruction, int, error) {
	var b strings.Builder
	i := start
	for {
		text, more := f.continues(f.Lines[i])
		b.WriteString(text)
		i++
		if !more {
			break
		}
		// Comment and blank lines inside a continuation are dropped.
		for i < len(f.Lines) {
			t := strings.TrimSpace(f.Lines[i])
			if t == "" || strings.HasPrefix(t, "#") {
				i++
				continue
			}
			break
		}
		if i >= len(f.Lines) {
			break
		}
		b.WriteByte(' ')
	}
	logical := strings.TrimSpace(b.String())
	keyword, args, _ := strings.Cut(logical, " ")
	if j := strings.IndexAny(keyword, "\t"); j >= 0 {
		keyword, args = keyword[:j], keyword[j+1:]+" "+args
	}
	in := &Instruction{
		Cmd:       strings.ToUpper(keyword),
		Args:      strings.TrimSpace(args),
		StartLine: start + 1,
		EndLine:   i,
	}
	in.Flags, in.Rest = splitFlags(in.Args)
	if strings.HasPrefix(in.Rest, "[") {
		var arr []string
		if err := json.Unmarshal([]byte(in.Rest), &arr); err == nil {
			in.JSON, in.IsJSON = arr, true
		}
	}
	if heredocCommands[in.Cmd] && !in.IsJSON {
		next, err := f.readHeredocs(in, i)
		if err != nil {
			return nil, 0, err
		}
		i = next
	}
	return in, i, nil
}

// readHeredocs collects the bodies of every heredoc opened on the
// instruction line, starting at physical line index i.
func (f *File) readHeredocs(in *Instruction, i int) (int, error) {
	for _, m := range heredocRe.FindAllStringSubmatch(in.Rest, -1) {
		if m[2] != m[4] {
			continue // mismatched quotes: not a heredoc marker
		}
		h := Heredoc{Name: m[3], StripTabs: m[1] == "-", Quoted: m[2] != ""}
		var body []string
		closed := false
		for i < len(f.Lines) {
			line := f.Lines[i]
			i++
			cmp := line
			if h.StripTabs {
				cmp = strings.TrimLeft(line, "\t")
				line = cmp
			}
			if cmp == h.Name {
				closed = true
				break
			}
			body = append(body, line)
		}
		if !closed {
			return 0, fmt.Errorf("line %d: heredoc %q is never closed", in.StartLine, h.Name)
		}
		h.Body = strings.Join(body, "\n")
		in.Heredocs = append(in.Heredocs, h)
		in.EndLine = i
	}
	return i, nil
}

// splitFlags separates leading "--name=value" options from the arguments.
func splitFlags(args string) ([]Flag, string) {
	var flags []Flag
	rest := strings.TrimSpace(args)
	for strings.HasPrefix(rest, "--") {
		end := strings.IndexAny(rest, " \t")
		tok := rest
		if end >= 0 {
			tok = rest[:end]
		}
		name, value, _ := strings.Cut(tok[2:], "=")
		if name == "" {
			break // a lone "--" is an argument
		}
		flags = append(flags, Flag{Name: strings.ToLower(name), Value: value})
		if end < 0 {
			rest = ""
			break
		}
		rest = strings.TrimSpace(rest[end:])
	}
	return flags, rest
}
