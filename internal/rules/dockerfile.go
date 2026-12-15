package rules

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/melisakumral/dockguard/internal/dockerfile"
)

// FixedUser is the user the root-user fix switches to.
const FixedUser = "10001:10001"

// knownTags maps common base images to a current, explicit tag that the
// unpinned-image fix suggests. It is a starting point, not a policy.
var knownTags = map[string]string{
	"alpine":          "3.25",
	"debian":          "13-slim",
	"ubuntu":          "24.04",
	"node":            "24-alpine",
	"python":          "3.14-slim",
	"golang":          "1.25-alpine",
	"nginx":           "1.30-alpine",
	"redis":           "8-alpine",
	"postgres":        "18-alpine",
	"httpd":           "2.4-alpine",
	"eclipse-temurin": "25-jre-alpine",
	"php":             "8.4-fpm-alpine",
	"ruby":            "3.4-slim",
	"mysql":           "8.4",
	"mongo":           "8.0",
	"busybox":         "1.37",
	"caddy":           "2-alpine",
}

// KnownTag returns the suggested tag for a base image, if there is one.
func KnownTag(image string) (string, bool) {
	t, ok := knownTags[dockerfile.ParseImageRef(image).ShortName()]
	return t, ok
}

// sensitivePorts are remote-administration and daemon ports that an image
// should not expose.
var sensitivePorts = map[int]string{
	21:   "FTP",
	22:   "SSH",
	23:   "Telnet",
	111:  "rpcbind",
	445:  "SMB",
	2375: "Docker API (plain text)",
	2376: "Docker API",
	3389: "RDP",
	5900: "VNC",
	5985: "WinRM",
	5986: "WinRM",
	6000: "X11",
}

// CheckDockerfile runs every enabled Dockerfile rule.
func CheckDockerfile(f *dockerfile.File, opts Options) []Finding {
	c := &dfChecker{f: f, opts: opts}
	for _, st := range f.Stages {
		c.checkFrom(st)
	}
	for _, in := range f.Instructions {
		c.checkInstruction(in)
	}
	c.checkFinal()
	for i := range c.out {
		c.out[i].File = f.Path
	}
	SortFindings(c.out)
	return c.out
}

type dfChecker struct {
	f    *dockerfile.File
	opts Options
	out  []Finding
}

func (c *dfChecker) add(id string, in *dockerfile.Instruction, msg string, edit *Edit, suggestion string) *Finding {
	if !c.opts.enabled(id) {
		return nil
	}
	fd := newFinding(id, in.StartLine, in.EndLine, msg)
	fd.Evidence = Redact(c.text(in))
	fd.Edit = edit
	fd.Suggestion = suggestion
	r, _ := Get(id)
	fd.Fixable = r.Fix == FixAuto && edit != nil
	c.out = append(c.out, fd)
	return &c.out[len(c.out)-1]
}

// text returns the instruction's source, trimmed to its first lines.
func (c *dfChecker) text(in *dockerfile.Instruction) string {
	end := in.EndLine
	if end-in.StartLine > 5 {
		end = in.StartLine + 5
	}
	return strings.Join(c.f.Lines[in.StartLine-1:end], "\n")
}

// replaceLine builds an edit that rewrites the instruction's lines.
func replaceAll(in *dockerfile.Instruction, lines ...string) *Edit {
	return &Edit{Start: in.StartLine, End: in.EndLine, Lines: lines}
}

func (c *dfChecker) checkFrom(st *dockerfile.Stage) {
	if st.Parent >= 0 || st.IsScratch() || len(st.Unresolved) > 0 || st.Resolved == "" {
		return
	}
	ref := dockerfile.ParseImageRef(st.Resolved)
	in := st.From
	switch {
	case ref.Digest != "":
		return
	case ref.Tag == "" || ref.Tag == "latest":
		what := "has no tag"
		if ref.Tag == "latest" {
			what = "uses :latest"
		}
		msg := fmt.Sprintf("%s %s; builds are not reproducible", ref.Name, what)
		var edit *Edit
		sugg := fmt.Sprintf("FROM %s:<version>", ref.Name)
		if tag, ok := KnownTag(st.Resolved); ok && !strings.Contains(st.Image, "$") {
			fixed := dockerfile.ImageRef{Name: ref.Name, Tag: tag}.String()
			line := c.f.Lines[in.StartLine-1]
			if strings.Contains(line, st.Image) {
				newLine := strings.Replace(line, st.Image, fixed, 1)
				edit = &Edit{Start: in.StartLine, End: in.StartLine, Lines: []string{newLine}}
				sugg = strings.TrimSpace(newLine)
			}
		}
		c.add("DG102", in, msg, edit, sugg)
	default:
		c.add("DG103", in, fmt.Sprintf("%s:%s is a mutable tag", ref.Name, ref.Tag), nil,
			fmt.Sprintf("FROM %s:%s@sha256:<digest>", ref.Name, ref.Tag))
	}
}

func (c *dfChecker) checkInstruction(in *dockerfile.Instruction) {
	switch in.Cmd {
	case "ENV":
		c.checkSecrets(in, "DG105")
	case "ARG":
		c.checkSecrets(in, "DG106")
	case "EXPOSE":
		c.checkExpose(in)
	case "ADD":
		c.checkAdd(in)
		c.checkSensitiveCopy(in)
	case "COPY":
		c.checkSensitiveCopy(in)
	case "RUN":
		c.checkRun(in)
	case "MAINTAINER":
		who := strings.TrimSpace(in.Rest)
		label := fmt.Sprintf("LABEL org.opencontainers.image.authors=%s", strconv.Quote(strings.Trim(who, `"`)))
		c.add("DG118", in, "MAINTAINER is deprecated", replaceAll(in, label), label)
	case "CMD", "ENTRYPOINT":
		c.checkShellForm(in)
	}
}

func (c *dfChecker) checkSecrets(in *dockerfile.Instruction, id string) {
	kvs := dockerfile.KeyValues(in.Rest, in.Cmd == "ENV")
	var leaked []string
	var keep []dockerfile.KV
	bareSecretArgs := []string{}
	for _, kv := range kvs {
		switch {
		case kv.HasValue && IsSecret(kv.Key, kv.Value):
			leaked = append(leaked, kv.Key)
			if in.Cmd == "ARG" {
				keep = append(keep, dockerfile.KV{Key: kv.Key})
			}
		case in.Cmd == "ARG" && !kv.HasValue && SecretName(kv.Key):
			bareSecretArgs = append(bareSecretArgs, kv.Key)
			keep = append(keep, kv)
		default:
			keep = append(keep, kv)
		}
	}
	if len(leaked) == 0 && len(bareSecretArgs) == 0 {
		return
	}
	hint := fmt.Sprintf("# dockguard %s: removed hardcoded %s; pass at run time or use RUN --mount=type=secret,id=%s",
		id, strings.Join(leaked, ", "), secretID(append(leaked, bareSecretArgs...)[0]))
	var lines []string
	if len(keep) > 0 && len(leaked) > 0 {
		lines = []string{hint, in.Cmd + " " + joinKV(keep)}
	} else if len(leaked) > 0 {
		lines = []string{hint}
	}
	if len(leaked) > 0 {
		msg := fmt.Sprintf("%s stores %s in the image", in.Cmd, strings.Join(leaked, ", "))
		sugg := fmt.Sprintf("RUN --mount=type=secret,id=%s ...", secretID(leaked[0]))
		if in.Cmd == "ENV" {
			sugg = fmt.Sprintf("# pass %s at run time: docker run -e %s", leaked[0], leaked[0])
		}
		c.add(id, in, msg, replaceAll(in, lines...), sugg)
		return
	}
	// A secret-named ARG without a default still lands in the history when
	// passed with --build-arg.
	if fd := c.add(id, in, fmt.Sprintf("build argument %s is recorded in the image history", strings.Join(bareSecretArgs, ", ")), nil,
		fmt.Sprintf("RUN --mount=type=secret,id=%s ...", secretID(bareSecretArgs[0]))); fd != nil {
		fd.Severity = Medium
	}
}

func secretID(key string) string { return strings.ToLower(key) }

func joinKV(kvs []dockerfile.KV) string {
	parts := make([]string, 0, len(kvs))
	for _, kv := range kvs {
		if !kv.HasValue {
			parts = append(parts, kv.Key)
			continue
		}
		v := kv.Value
		if v == "" || strings.ContainsAny(v, " \t\"'") {
			v = strconv.Quote(v)
		}
		parts = append(parts, kv.Key+"="+v)
	}
	return strings.Join(parts, " ")
}

func (c *dfChecker) checkExpose(in *dockerfile.Instruction) {
	var keep, bad []string
	for _, p := range strings.Fields(in.Rest) {
		num, _, _ := strings.Cut(p, "/")
		lo, hi := portRange(num)
		hit := ""
		for port, name := range sensitivePorts {
			if port >= lo && port <= hi {
				hit = fmt.Sprintf("%d (%s)", port, name)
				break
			}
		}
		if hit != "" {
			bad = append(bad, hit)
		} else {
			keep = append(keep, p)
		}
	}
	if len(bad) == 0 {
		return
	}
	edit := replaceAll(in)
	sugg := "remove the EXPOSE line"
	if len(keep) > 0 {
		edit = replaceAll(in, "EXPOSE "+strings.Join(keep, " "))
		sugg = "EXPOSE " + strings.Join(keep, " ")
	}
	c.add("DG104", in, "exposes "+strings.Join(bad, ", "), edit, sugg)
}

// portRange reads "80" or "8000-8010".
func portRange(s string) (int, int) {
	a, b, isRange := strings.Cut(s, "-")
	lo, err := strconv.Atoi(a)
	if err != nil {
		return -1, -1
	}
	if !isRange {
		return lo, lo
	}
	hi, err := strconv.Atoi(b)
	if err != nil {
		return lo, lo
	}
	return lo, hi
}

var urlRe = regexp.MustCompile(`^(?i)(https?|ftp)://`)

var archiveRe = regexp.MustCompile(`(?i)\.(tar|tar\.gz|tgz|tar\.bz2|tbz2?|tar\.xz|txz|tar\.zst)$`)

func (c *dfChecker) checkAdd(in *dockerfile.Instruction) {
	srcs := c.sources(in)
	remote := false
	for _, s := range srcs {
		if urlRe.MatchString(s) || strings.HasPrefix(s, "git@") {
			remote = true
		}
	}
	if remote {
		if _, ok := in.Flag("checksum"); !ok {
			c.add("DG107", in, "ADD fetches a remote file without a checksum", nil,
				"ADD --checksum=sha256:<digest> "+strings.TrimSpace(in.Rest))
		}
		return
	}
	for _, s := range srcs {
		if archiveRe.MatchString(s) {
			return // ADD extracts local archives; COPY would not
		}
	}
	if len(in.Heredocs) > 0 || len(srcs) == 0 {
		return
	}
	line := c.f.Lines[in.StartLine-1]
	idx := strings.Index(strings.ToUpper(line), "ADD")
	if idx < 0 {
		return
	}
	newLine := line[:idx] + "COPY" + line[idx+3:]
	edit := &Edit{Start: in.StartLine, End: in.StartLine, Lines: []string{newLine}}
	c.add("DG108", in, "ADD copies local files; COPY is explicit", edit, strings.TrimSpace(newLine))
}

// sources returns the source arguments of COPY/ADD (all but the last).
func (c *dfChecker) sources(in *dockerfile.Instruction) []string {
	args := in.JSON
	if !in.IsJSON {
		args = dockerfile.ShellWords(in.Rest)
	}
	var out []string
	for _, a := range args {
		if strings.HasPrefix(a, "<<") {
			continue
		}
		out = append(out, a)
	}
	if len(out) < 2 {
		return nil
	}
	return out[:len(out)-1]
}

var sensitiveFileRe = regexp.MustCompile(`(?i)(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519|\.env(\.[a-z]+)?|\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.ssh|\.aws|\.docker/config\.json|\.kube|credentials(\.json)?|[^/]*\.(pem|key|p12|pfx|jks|keystore))/?$`)

func (c *dfChecker) checkSensitiveCopy(in *dockerfile.Instruction) {
	if _, fromStage := in.Flag("from"); fromStage {
		return
	}
	for _, s := range c.sources(in) {
		if strings.HasSuffix(s, ".env.example") || strings.HasSuffix(s, ".env.sample") {
			continue
		}
		if sensitiveFileRe.MatchString(s) {
			c.add("DG120", in, fmt.Sprintf("%s copies %s into a layer", in.Cmd, s), nil,
				fmt.Sprintf("add %s to .dockerignore and mount it as a secret", s))
			return
		}
	}
}

var (
	pipeShellRe   = regexp.MustCompile(`(?i)\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(-E\s+)?(ba|z|da|k|a)?sh\b|\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(-E\s+)?(python[0-9.]*|perl|ruby|node)\b`)
	shellSubRe    = regexp.MustCompile(`(?i)\b(ba)?sh\s+(-c\s+)?["']?\$\((curl|wget)\b|\b(ba)?sh\s+<\(\s*(curl|wget)\b`)
	aptInstallRe  = regexp.MustCompile(`\bapt(-get)?\s+(-[^\s]+\s+)*install\b`)
	aptCleanRe    = regexp.MustCompile(`rm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+[^;&|]*/var/lib/apt/lists`)
	apkAddRe      = regexp.MustCompile(`\bapk\s+(-[^\s]+\s+)*add\b`)
	pipInstallRe  = regexp.MustCompile(`\bpip[0-9.]*\s+(-[^\s]+\s+)*install\b`)
	sudoRe        = regexp.MustCompile(`(^|[;&|(]\s*|\s)sudo\s`)
	chmodWorldRe  = regexp.MustCompile(`\bchmod\s+(-[a-zA-Z]+\s+)*(\b0?[0-7][0-7][2367]\b|[ugoa]*o[ugoa]*\+[rwxXst]*w|a\+[rwxXst]*w|\+[rwxXst]*w)`)
	aptUpgradeRe  = regexp.MustCompile(`\bapt(-get)?\s+(-[^\s]+\s+)*(dist-)?upgrade\b`)
	cacheMountAPT = regexp.MustCompile(`type=cache[^ ]*target=/var/(lib|cache)/apt`)
)

func (c *dfChecker) checkRun(in *dockerfile.Instruction) {
	script := in.Script()
	if in.IsJSON {
		script = strings.Join(in.JSON, " ")
	}
	mounts := strings.Join(in.FlagValues("mount"), " ")
	if pipeShellRe.MatchString(script) || shellSubRe.MatchString(script) {
		c.add("DG109", in, "a downloaded script runs without verification", nil,
			"RUN curl -fsSLo /tmp/install.sh <url> && echo \"<sha256>  /tmp/install.sh\" | sha256sum -c - && sh /tmp/install.sh")
	}
	if sudoRe.MatchString(script) {
		c.add("DG115", in, "sudo in a build step", nil, "run this step before USER, without sudo")
	}
	if m := chmodWorldRe.FindString(script); m != "" {
		c.add("DG116", in, fmt.Sprintf("%q makes files world-writable", strings.TrimSpace(m)), nil,
			"chown 10001:10001 <path> && chmod 750 <path>")
	}
	if aptUpgradeRe.MatchString(script) {
		c.add("DG119", in, "the build upgrades distribution packages", nil, "remove the upgrade and bump the base image")
	}
	editable := len(in.Heredocs) == 0 && !in.IsJSON
	if aptInstallRe.MatchString(script) {
		if !strings.Contains(script, "--no-install-recommends") {
			var edit *Edit
			sugg := "apt-get install -y --no-install-recommends ..."
			if editable {
				edit = c.rewrite(in, func(s string) string {
					return aptInstallRe.ReplaceAllStringFunc(s, func(m string) string { return m + " --no-install-recommends" })
				})
				sugg = editSuggestion(edit)
			}
			c.add("DG111", in, "apt-get install pulls recommended packages", edit, sugg)
		}
		if !aptCleanRe.MatchString(script) && !cacheMountAPT.MatchString(mounts) {
			var edit *Edit
			sugg := "... && rm -rf /var/lib/apt/lists/*"
			if editable {
				edit = c.appendCommand(in, "rm -rf /var/lib/apt/lists/*")
				sugg = editSuggestion(edit)
			}
			c.add("DG110", in, "the APT package lists stay in this layer", edit, sugg)
		}
	}
	if apkAddRe.MatchString(script) && !strings.Contains(script, "--no-cache") && !strings.Contains(mounts, "/var/cache/apk") {
		var edit *Edit
		sugg := "apk add --no-cache ..."
		if editable {
			edit = c.rewrite(in, func(s string) string {
				return apkAddRe.ReplaceAllStringFunc(s, func(m string) string { return m + " --no-cache" })
			})
			sugg = editSuggestion(edit)
		}
		c.add("DG112", in, "apk add keeps its cache", edit, sugg)
	}
	if pipInstallRe.MatchString(script) && !strings.Contains(script, "--no-cache-dir") &&
		!strings.Contains(mounts, ".cache/pip") && !c.envSet(in, "PIP_NO_CACHE_DIR") {
		var edit *Edit
		sugg := "pip install --no-cache-dir ..."
		if editable {
			edit = c.rewrite(in, func(s string) string {
				return pipInstallRe.ReplaceAllStringFunc(s, func(m string) string { return m + " --no-cache-dir" })
			})
			sugg = editSuggestion(edit)
		}
		c.add("DG113", in, "pip keeps its download cache", edit, sugg)
	}
}

func editSuggestion(e *Edit) string {
	if e == nil {
		return ""
	}
	return strings.TrimSpace(strings.Join(e.Lines, "\n"))
}

// envSet reports whether the instruction's stage defines an ENV or ARG.
func (c *dfChecker) envSet(in *dockerfile.Instruction, name string) bool {
	if in.Stage < 0 || in.Stage >= len(c.f.Stages) {
		return false
	}
	_, ok := c.f.Stages[in.Stage].Vars[name]
	return ok
}

// rewrite applies fn to each physical line of the instruction.
func (c *dfChecker) rewrite(in *dockerfile.Instruction, fn func(string) string) *Edit {
	lines := make([]string, 0, in.EndLine-in.StartLine+1)
	changed := false
	for _, l := range c.f.Lines[in.StartLine-1 : in.EndLine] {
		n := fn(l)
		changed = changed || n != l
		lines = append(lines, n)
	}
	if !changed {
		return nil
	}
	return &Edit{Start: in.StartLine, End: in.EndLine, Lines: lines}
}

// appendCommand adds "&& cmd" at the end of a RUN, keeping continuations.
func (c *dfChecker) appendCommand(in *dockerfile.Instruction, cmd string) *Edit {
	lines := append([]string(nil), c.f.Lines[in.StartLine-1:in.EndLine]...)
	last := strings.TrimRight(lines[len(lines)-1], " \t")
	if len(lines) == 1 {
		lines[0] = last + " && " + cmd
	} else {
		indent := leadingSpace(lines[len(lines)-1])
		if indent == "" {
			indent = "    "
		}
		lines[len(lines)-1] = last + " " + string(c.f.Escape)
		lines = append(lines, indent+"&& "+cmd)
	}
	return &Edit{Start: in.StartLine, End: in.EndLine, Lines: lines}
}

func leadingSpace(s string) string { return s[:len(s)-len(strings.TrimLeft(s, " \t"))] }

const shellMeta = "$|&;<>*?`()'\"\\~#{}[]="

func (c *dfChecker) checkShellForm(in *dockerfile.Instruction) {
	if in.IsJSON || strings.TrimSpace(in.Rest) == "" {
		return
	}
	stage := c.f.Stages[in.Stage]
	if stage != c.f.Final() {
		return
	}
	// Only the instruction that takes effect matters.
	if stage.Last(in.Cmd) != in {
		return
	}
	var edit *Edit
	sugg := in.Cmd + ` ["executable", "arg"]`
	if !strings.ContainsAny(in.Rest, shellMeta) && in.StartLine == in.EndLine {
		words := strings.Fields(in.Rest)
		b, _ := json.Marshal(words)
		arr := strings.ReplaceAll(string(b), `","`, `", "`)
		line := c.f.Lines[in.StartLine-1]
		newLine := leadingSpace(line) + in.Cmd + " " + arr
		edit = &Edit{Start: in.StartLine, End: in.EndLine, Lines: []string{newLine}}
		sugg = strings.TrimSpace(newLine)
	}
	c.add("DG117", in, in.Cmd+" runs through /bin/sh -c and will not receive signals", edit, sugg)
}

// trailingMeta are the instructions a USER fix is inserted in front of.
var trailingMeta = map[string]bool{
	"CMD": true, "ENTRYPOINT": true, "HEALTHCHECK": true, "EXPOSE": true,
	"STOPSIGNAL": true, "LABEL": true, "ONBUILD": true, "VOLUME": true,
}

func (c *dfChecker) checkFinal() {
	final := c.f.Final()
	if final == nil {
		return
	}
	c.checkUser(final)
	if !c.inherits(final, "HEALTHCHECK") {
		c.add("DG114", final.From, "the final stage has no HEALTHCHECK", nil,
			`HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1`)
	}
}

// inherits reports whether the stage or a parent stage has the keyword.
func (c *dfChecker) inherits(st *dockerfile.Stage, cmd string) bool {
	for s := st; s != nil; {
		if s.Has(cmd) {
			return true
		}
		if s.Parent < 0 {
			return false
		}
		s = c.f.Stages[s.Parent]
	}
	return false
}

func (c *dfChecker) checkUser(final *dockerfile.Stage) {
	var last *dockerfile.Instruction
	for s := final; s != nil && last == nil; {
		last = s.Last("USER")
		if s.Parent < 0 {
			break
		}
		s = c.f.Stages[s.Parent]
	}
	if last != nil {
		user := dockerfile.Expand(strings.TrimSpace(last.Rest), final.Vars)
		name, _, _ := strings.Cut(user, ":")
		if name != "root" && name != "0" {
			return
		}
		if last.Stage != final.Index {
			// Switching back to root happened in a parent stage: add USER here.
			c.add("DG101", final.From, "the final stage inherits USER "+user, c.insertUser(final), "USER "+FixedUser)
			return
		}
		c.add("DG101", last, "USER switches to "+user+" and is never changed back", replaceAll(last, "USER "+FixedUser), "USER "+FixedUser)
		return
	}
	c.add("DG101", final.From, "no USER instruction: the container runs as root", c.insertUser(final), "USER "+FixedUser)
}

// insertUser places a USER line after the last build step of the stage,
// in front of the trailing metadata (CMD, ENTRYPOINT, HEALTHCHECK, ...).
func (c *dfChecker) insertUser(st *dockerfile.Stage) *Edit {
	at := st.From.EndLine + 1
	for i := len(st.Instructions) - 1; i >= 0; i-- {
		in := st.Instructions[i]
		if !trailingMeta[in.Cmd] {
			at = in.EndLine + 1
			break
		}
		at = in.StartLine
	}
	return &Edit{Start: at, End: at - 1, Lines: []string{"USER " + FixedUser}}
}
