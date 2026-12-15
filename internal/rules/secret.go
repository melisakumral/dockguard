package rules

import (
	"regexp"
	"strings"
)

// secretKeyRe matches variable names that usually hold credentials.
var secretKeyRe = regexp.MustCompile(`(?i)(passw(or)?d|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|credential|auth[_-]?key|client[_-]?secret|signing[_-]?key|encryption[_-]?key)`)

// nonSecretSuffix marks names that point at a secret rather than hold one.
var nonSecretSuffix = regexp.MustCompile(`(?i)(_FILE|_PATH|_DIR|_URL|_URI|_HOST|_PORT|_ENDPOINT|_LENGTH|_TTL|_TIMEOUT|_EXPIRY|_EXPIRES|_TYPE|_ID|_NAME|_USER|_USERNAME|_HEADER)$`)

// secretValueRes match well-known credential formats regardless of name.
var secretValueRes = []*regexp.Regexp{
	regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),                          // AWS access key ID
	regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`),                // GitHub token
	regexp.MustCompile(`\bxox[abposr]-[A-Za-z0-9-]{10,}\b`),             // Slack token
	regexp.MustCompile(`\bsk_live_[A-Za-z0-9]{16,}\b`),                  // Stripe secret key
	regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),            // PEM private key
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.`), // JWT
	regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]+@`), // URL with credentials
}

// SecretName reports whether a variable name looks like it holds a secret.
func SecretName(key string) bool {
	return secretKeyRe.MatchString(key) && !nonSecretSuffix.MatchString(key)
}

// SecretValue reports whether a value matches a known credential format.
func SecretValue(v string) bool {
	for _, re := range secretValueRes {
		if re.MatchString(v) {
			return true
		}
	}
	return false
}

// literalValue reports whether v is a hardcoded value rather than empty or
// a reference to another variable such as "${DB_PASSWORD}".
func literalValue(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return false
	}
	if m := varRefRe.FindStringSubmatch(v); m != nil {
		// "$NAME", "${NAME}" and "${NAME:?msg}" read the value elsewhere;
		// "${NAME:-fallback}" hardcodes the fallback.
		return strings.HasSuffix(m[1], "-") && m[2] != ""
	}
	return true
}

// varRefRe matches a value that is only a variable reference.
var varRefRe = regexp.MustCompile(`^\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[A-Za-z_][A-Za-z0-9_]*(?:(:?[-?+])([^}]*))?\})$`)

// IsSecret reports whether a key/value pair is a hardcoded credential.
func IsSecret(key, value string) bool {
	if !literalValue(value) {
		return false
	}
	return SecretName(key) || SecretValue(value)
}

const mask = "****"

// Redact hides credential values in a line of Dockerfile or compose text so
// that findings, reports and the dashboard never repeat a secret.
func Redact(s string) string {
	for _, re := range secretValueRes {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			if strings.Contains(m, "://") {
				// Keep the scheme and user, hide the password.
				at := strings.LastIndex(m, ":")
				return m[:at+1] + mask + "@"
			}
			if len(m) > 4 {
				return m[:4] + mask
			}
			return mask
		})
	}
	return redactAssignments(s)
}

// keyRe finds "KEY=" and "KEY: " in a line.
var keyRe = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.-]*)(=|:[ \t]+)`)

// legacyRe finds the old "ENV KEY value with spaces" form.
var legacyRe = regexp.MustCompile(`^(\s*(?i:ENV|ARG)\s+)([A-Za-z_][A-Za-z0-9_]*)(\s+)(\S.*)$`)

func redactAssignments(s string) string {
	if m := legacyRe.FindStringSubmatch(s); m != nil && SecretName(m[2]) && literalValue(m[4]) {
		return m[1] + m[2] + m[3] + mask
	}
	var b strings.Builder
	last := 0
	for _, m := range keyRe.FindAllStringSubmatchIndex(s, -1) {
		if m[0] < last {
			continue
		}
		key := s[m[2]:m[3]]
		start := m[1]
		end := valueEnd(s, start)
		val := s[start:end]
		if !SecretName(key) || !literalValue(strings.Trim(val, `"'`)) {
			continue
		}
		b.WriteString(s[last:start])
		if val != "" && (val[0] == '"' || val[0] == '\'') {
			b.WriteString(val[:1] + mask + val[:1])
		} else {
			b.WriteString(mask)
		}
		last = end
	}
	b.WriteString(s[last:])
	return b.String()
}

// valueEnd returns the end of the value that starts at i: a quoted string,
// a "${...}" reference, or a run of non-space characters.
func valueEnd(s string, i int) int {
	if i >= len(s) {
		return i
	}
	switch {
	case s[i] == '"' || s[i] == '\'':
		if j := strings.IndexByte(s[i+1:], s[i]); j >= 0 {
			return i + j + 2
		}
		return len(s)
	case strings.HasPrefix(s[i:], "${"):
		if j := strings.IndexByte(s[i:], '}'); j >= 0 {
			return i + j + 1
		}
	}
	j := i
	for j < len(s) && s[j] != ' ' && s[j] != '\t' {
		j++
	}
	return j
}
