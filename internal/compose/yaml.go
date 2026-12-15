// Package compose reads docker-compose files: a small indentation-based
// YAML subset parser, JSON input, and a typed view of the service keys the
// rules need.
package compose

import (
	"fmt"
	"strconv"
	"strings"
)

// Kind is the type of a YAML node.
type Kind int

// Node kinds.
const (
	Null Kind = iota
	Scalar
	Map
	Seq
)

// Node is a YAML value with the line it starts on.
type Node struct {
	Kind   Kind
	Value  string // scalars
	Quoted bool   // the scalar was quoted
	Line   int
	Keys   []string // maps, in source order
	Vals   []*Node  // maps, parallel to Keys
	KLines []int    // maps, the line of each key
	Items  []*Node  // sequences
}

// Get returns the value of a map key, or nil.
func (n *Node) Get(key string) *Node {
	if n == nil || n.Kind != Map {
		return nil
	}
	for i, k := range n.Keys {
		if k == key {
			return n.Vals[i]
		}
	}
	return nil
}

// KeyLine returns the line of a map key, or the map's own line.
func (n *Node) KeyLine(key string) int {
	if v := n.Get(key); v != nil && v.Line > 0 {
		return v.Line
	}
	if n == nil {
		return 0
	}
	return n.Line
}

func (n *Node) set(key string, v *Node, line int) {
	for i, k := range n.Keys {
		if k == key {
			n.Vals[i], n.KLines[i] = v, line
			return
		}
	}
	n.Keys = append(n.Keys, key)
	n.Vals = append(n.Vals, v)
	n.KLines = append(n.KLines, line)
}

// Bool reads a YAML boolean scalar.
func (n *Node) Bool() (bool, bool) {
	if n == nil || n.Kind != Scalar {
		return false, false
	}
	switch strings.ToLower(n.Value) {
	case "true", "yes", "on":
		return true, true
	case "false", "no", "off":
		return false, true
	}
	return false, false
}

// Strings returns the scalar items of a sequence, or a lone scalar.
func (n *Node) Strings() []string {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case Scalar:
		return []string{n.Value}
	case Seq:
		out := make([]string, 0, len(n.Items))
		for _, it := range n.Items {
			if it.Kind == Scalar {
				out = append(out, it.Value)
			}
		}
		return out
	}
	return nil
}

// SyntaxError is a YAML input the subset parser cannot read.
type SyntaxError struct {
	Line int
	Msg  string
}

func (e *SyntaxError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Msg) }

type yline struct {
	num    int    // 1-based
	indent int    // leading spaces
	text   string // content without indent and comment
}

type yparser struct {
	lines   []yline
	raw     []string
	pos     int
	anchors map[string]*Node
}

// ParseYAML parses the supported YAML subset: block mappings and
// sequences, flow collections on one line, plain and quoted scalars, block
// scalars (| and >), comments, anchors, aliases and "<<" merge keys. Only
// the first document of a stream is read.
func ParseYAML(src []byte) (*Node, error) {
	text := strings.TrimPrefix(string(src), "\xef\xbb\xbf")
	raw := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	p := &yparser{raw: raw, anchors: map[string]*Node{}}
	started := false
	for i, r := range raw {
		trimmed := strings.TrimSpace(r)
		if trimmed == "---" || strings.HasPrefix(trimmed, "--- ") {
			if started {
				break
			}
			started = true
			continue
		}
		if trimmed == "..." {
			break
		}
		if strings.HasPrefix(trimmed, "%") && !started {
			continue // %YAML / %TAG directives
		}
		content := stripComment(r)
		if strings.TrimSpace(content) == "" {
			continue
		}
		started = true
		ind := len(content) - len(strings.TrimLeft(content, " "))
		if strings.HasPrefix(content[ind:], "\t") {
			return nil, &SyntaxError{i + 1, "tab used for indentation"}
		}
		p.lines = append(p.lines, yline{num: i + 1, indent: ind, text: strings.TrimRight(content[ind:], " \t")})
	}
	if len(p.lines) == 0 {
		return &Node{Kind: Null}, nil
	}
	n, err := p.block(p.lines[0].indent)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		l := p.lines[p.pos]
		return nil, &SyntaxError{l.num, "unexpected indentation"}
	}
	return n, nil
}

// stripComment removes a trailing "# comment" that is not inside quotes.
func stripComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				if quote == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			} else if c == '\\' && quote == '"' {
				i++
			}
		case c == '"' || c == '\'':
			if i == 0 || strings.ContainsRune(" \t:[{,-", rune(s[i-1])) {
				quote = c
			}
		case c == '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return s[:i]
			}
		}
	}
	return s
}

func isSeqItem(text string) bool { return text == "-" || strings.HasPrefix(text, "- ") }

func (p *yparser) block(indent int) (*Node, error) {
	if p.pos >= len(p.lines) {
		return &Node{Kind: Null}, nil
	}
	if isSeqItem(p.lines[p.pos].text) {
		return p.seq(indent)
	}
	return p.mapping(indent)
}

func (p *yparser) mapping(indent int) (*Node, error) {
	n := &Node{Kind: Map, Line: p.lines[p.pos].num}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, &SyntaxError{l.num, "unexpected indentation"}
		}
		if isSeqItem(l.text) {
			break
		}
		key, rest, ok := splitKey(l.text)
		if !ok {
			return nil, &SyntaxError{l.num, fmt.Sprintf("expected \"key: value\", got %q", l.text)}
		}
		p.pos++
		v, err := p.value(rest, indent, l.num)
		if err != nil {
			return nil, err
		}
		if key == "<<" {
			if err := merge(n, v, l.num); err != nil {
				return nil, err
			}
			continue
		}
		n.set(key, v, l.num)
	}
	return n, nil
}

func merge(dst, src *Node, line int) error {
	srcs := []*Node{src}
	if src.Kind == Seq {
		srcs = src.Items
	}
	for _, s := range srcs {
		if s.Kind != Map {
			return &SyntaxError{line, "merge key needs a mapping"}
		}
		for i, k := range s.Keys {
			if dst.Get(k) == nil {
				dst.set(k, s.Vals[i], s.KLines[i])
			}
		}
	}
	return nil
}

func (p *yparser) seq(indent int) (*Node, error) {
	n := &Node{Kind: Seq, Line: p.lines[p.pos].num}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent != indent || !isSeqItem(l.text) {
			if l.indent > indent {
				return nil, &SyntaxError{l.num, "unexpected indentation"}
			}
			break
		}
		content := strings.TrimPrefix(l.text, "-")
		trimmed := strings.TrimLeft(content, " ")
		if trimmed == "" {
			p.pos++
			item, err := p.nested(indent, l.num)
			if err != nil {
				return nil, err
			}
			n.Items = append(n.Items, item)
			continue
		}
		if _, _, isKey := splitKey(trimmed); isKey && !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
			// "- key: value" starts a mapping indented to the key's column.
			col := indent + 1 + (len(content) - len(trimmed))
			p.lines[p.pos] = yline{num: l.num, indent: col, text: trimmed}
			item, err := p.mapping(col)
			if err != nil {
				return nil, err
			}
			n.Items = append(n.Items, item)
			continue
		}
		p.pos++
		item, err := p.value(trimmed, indent, l.num)
		if err != nil {
			return nil, err
		}
		n.Items = append(n.Items, item)
	}
	return n, nil
}

// nested parses the block under a key or "-" with nothing after it.
func (p *yparser) nested(indent, line int) (*Node, error) {
	if p.pos >= len(p.lines) {
		return &Node{Kind: Null, Line: line}, nil
	}
	next := p.lines[p.pos]
	if next.indent > indent {
		return p.block(next.indent)
	}
	if next.indent == indent && isSeqItem(next.text) {
		// Compose files often write a key's list at the key's own column.
		return p.seq(indent)
	}
	return &Node{Kind: Null, Line: line}, nil
}

// value parses what follows "key:" or "- ".
func (p *yparser) value(rest string, indent, line int) (*Node, error) {
	anchor := ""
	if strings.HasPrefix(rest, "&") {
		name, after, _ := strings.Cut(rest[1:], " ")
		anchor, rest = name, strings.TrimSpace(after)
	}
	if strings.HasPrefix(rest, "!") {
		_, after, _ := strings.Cut(rest, " ") // drop tags such as !!str
		rest = strings.TrimSpace(after)
	}
	var n *Node
	var err error
	switch {
	case rest == "":
		n, err = p.nested(indent, line)
		if err == nil && n.Kind == Null {
			n.Line = line
		}
	case strings.HasPrefix(rest, "*"):
		a, ok := p.anchors[rest[1:]]
		if !ok {
			return nil, &SyntaxError{line, fmt.Sprintf("unknown alias %q", rest)}
		}
		n = a
	case rest[0] == '|' || rest[0] == '>':
		n = p.blockScalar(rest, indent, line)
	case rest[0] == '[' || rest[0] == '{':
		fp := &flowParser{s: rest, line: line}
		n, err = fp.parse()
		if err == nil && strings.TrimSpace(fp.s[fp.i:]) != "" {
			err = &SyntaxError{line, "multi-line or trailing flow collections are not supported"}
		}
	default:
		n, err = scalar(rest, line)
	}
	if err != nil {
		return nil, err
	}
	if anchor != "" {
		p.anchors[anchor] = n
	}
	return n, nil
}

// blockScalar reads a literal (|) or folded (>) scalar from the raw lines.
func (p *yparser) blockScalar(header string, indent, line int) *Node {
	var body []string
	// The body is every raw line after the header that is blank or indented
	// deeper than the parent key.
	r := line // raw index of the line after the header
	bodyIndent := -1
	for r < len(p.raw) {
		s := p.raw[r]
		if strings.TrimSpace(s) == "" {
			body = append(body, "")
			r++
			continue
		}
		ind := len(s) - len(strings.TrimLeft(s, " "))
		if ind <= indent {
			break
		}
		if bodyIndent < 0 {
			bodyIndent = ind
		}
		if ind < bodyIndent {
			break
		}
		body = append(body, s[bodyIndent:])
		r++
	}
	// Skip the structural lines that belonged to the body.
	for p.pos < len(p.lines) && p.lines[p.pos].num <= r {
		p.pos++
	}
	for len(body) > 0 && body[len(body)-1] == "" {
		body = body[:len(body)-1]
	}
	sep := "\n"
	if header[0] == '>' {
		sep = " "
	}
	v := strings.Join(body, sep)
	if !strings.Contains(header, "-") {
		v += "\n"
	}
	return &Node{Kind: Scalar, Value: v, Quoted: true, Line: line}
}

// splitKey finds "key: rest" outside quotes.
func splitKey(text string) (string, string, bool) {
	if text == "" {
		return "", "", false
	}
	if text[0] == '"' || text[0] == '\'' {
		end := closingQuote(text, text[0])
		if end < 0 || end+1 >= len(text) || text[end+1] != ':' {
			return "", "", false
		}
		after := text[end+2:]
		if after != "" && after[0] != ' ' {
			return "", "", false
		}
		key, err := unquoteScalar(text[:end+1])
		if err != nil {
			return "", "", false
		}
		return key, strings.TrimSpace(after), true
	}
	for i := 0; i < len(text); i++ {
		if text[i] == ':' && (i+1 == len(text) || text[i+1] == ' ') {
			return strings.TrimSpace(text[:i]), strings.TrimSpace(text[i+1:]), true
		}
	}
	return "", "", false
}

func closingQuote(s string, q byte) int {
	for i := 1; i < len(s); i++ {
		switch {
		case q == '"' && s[i] == '\\':
			i++
		case s[i] == q:
			if q == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			return i
		}
	}
	return -1
}

func scalar(s string, line int) (*Node, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "~" || s == "null" || s == "Null" || s == "NULL" {
		return &Node{Kind: Null, Line: line}, nil
	}
	if s[0] == '"' || s[0] == '\'' {
		v, err := unquoteScalar(s)
		if err != nil {
			return nil, &SyntaxError{line, err.Error()}
		}
		return &Node{Kind: Scalar, Value: v, Quoted: true, Line: line}, nil
	}
	return &Node{Kind: Scalar, Value: s, Line: line}, nil
}

func unquoteScalar(s string) (string, error) {
	q := s[0]
	end := closingQuote(s, q)
	if end != len(s)-1 {
		return "", fmt.Errorf("unterminated or trailing text after quoted string %s", s)
	}
	inner := s[1:end]
	if q == '\'' {
		return strings.ReplaceAll(inner, "''", "'"), nil
	}
	v, err := strconv.Unquote(`"` + inner + `"`)
	if err != nil {
		return "", fmt.Errorf("bad escape in %s", s)
	}
	return v, nil
}

// flowParser reads one-line flow collections: [a, b] and {k: v}.
type flowParser struct {
	s    string
	i    int
	line int
}

func (f *flowParser) skip() {
	for f.i < len(f.s) && (f.s[f.i] == ' ' || f.s[f.i] == '\t') {
		f.i++
	}
}

func (f *flowParser) parse() (*Node, error) {
	f.skip()
	if f.i >= len(f.s) {
		return nil, &SyntaxError{f.line, "unterminated flow collection"}
	}
	switch f.s[f.i] {
	case '[':
		f.i++
		n := &Node{Kind: Seq, Line: f.line}
		for {
			f.skip()
			if f.i < len(f.s) && f.s[f.i] == ']' {
				f.i++
				return n, nil
			}
			it, err := f.parse()
			if err != nil {
				return nil, err
			}
			n.Items = append(n.Items, it)
			if err := f.sep(']'); err != nil {
				return nil, err
			}
		}
	case '{':
		f.i++
		n := &Node{Kind: Map, Line: f.line}
		for {
			f.skip()
			if f.i < len(f.s) && f.s[f.i] == '}' {
				f.i++
				return n, nil
			}
			k, err := f.parse()
			if err != nil {
				return nil, err
			}
			f.skip()
			var v *Node
			if f.i < len(f.s) && f.s[f.i] == ':' {
				f.i++
				if v, err = f.parse(); err != nil {
					return nil, err
				}
			} else {
				v = &Node{Kind: Null, Line: f.line}
			}
			n.set(k.Value, v, f.line)
			if err := f.sep('}'); err != nil {
				return nil, err
			}
		}
	case '"', '\'':
		end := closingQuote(f.s[f.i:], f.s[f.i])
		if end < 0 {
			return nil, &SyntaxError{f.line, "unterminated quoted string"}
		}
		tok := f.s[f.i : f.i+end+1]
		f.i += end + 1
		return scalar(tok, f.line)
	}
	start := f.i
	for f.i < len(f.s) && !strings.ContainsRune(",]}", rune(f.s[f.i])) {
		if f.s[f.i] == ':' && (f.i+1 == len(f.s) || f.s[f.i+1] == ' ') {
			break
		}
		f.i++
	}
	return scalar(f.s[start:f.i], f.line)
}

func (f *flowParser) sep(closer byte) error {
	f.skip()
	if f.i >= len(f.s) {
		return &SyntaxError{f.line, "unterminated flow collection"}
	}
	switch f.s[f.i] {
	case ',':
		f.i++
		return nil
	case closer:
		return nil
	}
	return &SyntaxError{f.line, fmt.Sprintf("unexpected %q in flow collection", f.s[f.i])}
}
