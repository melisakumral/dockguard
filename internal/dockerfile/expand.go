package dockerfile

import "strings"

// Expand substitutes $NAME, ${NAME}, ${NAME:-word}, ${NAME-word},
// ${NAME:+word} and ${NAME+word} from vars. Unknown names expand to the
// empty string, as in Docker. "\$" yields a literal dollar sign.
func Expand(s string, vars map[string]string) string {
	out, _ := ExpandStrict(s, vars)
	return out
}

// ExpandStrict is Expand that also reports the names it could not resolve.
func ExpandStrict(s string, vars map[string]string) (string, []string) {
	if !strings.ContainsRune(s, '$') {
		return s, nil
	}
	var b strings.Builder
	var missing []string
	lookup := func(name string) (string, bool) {
		v, ok := vars[name]
		return v, ok
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && i+1 < len(s) && s[i+1] == '$' {
			b.WriteByte('$')
			i++
			continue
		}
		if c != '$' || i+1 >= len(s) {
			b.WriteByte(c)
			continue
		}
		if s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				b.WriteString(s[i:])
				break
			}
			expr := s[i+2 : i+2+end]
			i += 2 + end
			val, miss := expandBraced(expr, lookup)
			if miss != "" {
				missing = append(missing, miss)
			}
			b.WriteString(val)
			continue
		}
		j := i + 1
		for j < len(s) && isNameByte(s[j], j == i+1) {
			j++
		}
		if j == i+1 {
			b.WriteByte(c)
			continue
		}
		name := s[i+1 : j]
		v, ok := lookup(name)
		if !ok {
			missing = append(missing, name)
		}
		b.WriteString(v)
		i = j - 1
	}
	return b.String(), missing
}

func expandBraced(expr string, lookup func(string) (string, bool)) (string, string) {
	name := expr
	op, word := "", ""
	for _, o := range []string{":-", ":+", "-", "+"} {
		if k := strings.Index(expr, o); k > 0 {
			name, op, word = expr[:k], o, expr[k+len(o):]
			break
		}
	}
	v, ok := lookup(name)
	switch op {
	case ":-":
		if !ok || v == "" {
			return word, ""
		}
	case "-":
		if !ok {
			return word, ""
		}
	case ":+":
		if ok && v != "" {
			return word, ""
		}
		return "", ""
	case "+":
		if ok {
			return word, ""
		}
		return "", ""
	}
	if !ok {
		return "", name
	}
	return v, ""
}

func isNameByte(c byte, first bool) bool {
	switch {
	case c == '_', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		return true
	case c >= '0' && c <= '9':
		return !first
	}
	return false
}

// KV is one key/value pair of an ENV, ARG or LABEL instruction.
type KV struct {
	Key      string
	Value    string
	HasValue bool
}

// KeyValues splits "k=v k2=\"v 2\"" into pairs. When legacy is true, the
// old "ENV key value with spaces" form is accepted for a single pair.
func KeyValues(rest string, legacy bool) []KV {
	words := ShellWords(rest)
	if len(words) == 0 {
		return nil
	}
	if legacy && !strings.Contains(words[0], "=") && len(words) > 1 {
		key, value, _ := strings.Cut(strings.TrimSpace(rest), " ")
		return []KV{{Key: key, Value: unquote(strings.TrimSpace(value)), HasValue: true}}
	}
	out := make([]KV, 0, len(words))
	for _, w := range words {
		k, v, ok := strings.Cut(w, "=")
		out = append(out, KV{Key: k, Value: v, HasValue: ok})
	}
	return out
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// ShellWords splits s on unquoted whitespace and removes the quotes, the way
// a POSIX shell would for simple words. Variables are left untouched.
func ShellWords(s string) []string {
	var words []string
	var b strings.Builder
	in := false
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
				continue
			}
			if c == '\\' && quote == '"' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
				i++
				c = s[i]
			}
			b.WriteByte(c)
		case c == '"' || c == '\'':
			quote, in = c, true
		case c == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
			in = true
		case c == ' ' || c == '\t' || c == '\n':
			if in {
				words = append(words, b.String())
				b.Reset()
				in = false
			}
		default:
			b.WriteByte(c)
			in = true
		}
	}
	if in {
		words = append(words, b.String())
	}
	return words
}
