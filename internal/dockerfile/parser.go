// Package dockerfile is a small, dependency-free Dockerfile parser that keeps
// enough positional information to report findings on exact lines and to
// rewrite instructions without touching the rest of the file.
package dockerfile

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
)

// Instruction is one logical Dockerfile instruction. A logical instruction can
// span several physical lines (backslash continuations, heredocs).
type Instruction struct {
	Cmd       string    // upper-cased keyword, e.g. "RUN"
	Original  string    // exact source text of every physical line it covers
	Value     string    // arguments after the flags, continuation lines joined
	Flags     []string  // leading flags such as --chown=app:app or --mount=...
	JSON      []string  // exec-form arguments when IsJSON is true
	IsJSON    bool      // instruction uses exec form: ["a", "b"]
	Heredocs  []Heredoc // heredoc bodies attached to RUN/COPY/ADD
	StartLine int       // 1-based, inclusive
	EndLine   int       // 1-based, inclusive
	Stage     int       // index into File.Stages, -1 before the first FROM

	ignore map[string]bool
}

// Heredoc is an inline document, e.g. RUN <<EOF ... EOF.
type Heredoc struct {
	Name string
	Body string
}

// Flag returns the value of a leading flag (--name=value). A bare flag
// (--name) returns "" and true.
func (in *Instruction) Flag(name string) (string, bool) {
	prefix := "--" + name
	for _, f := range in.Flags {
		if f == prefix {
			return "", true
		}
		if strings.HasPrefix(f, prefix+"=") {
			return f[len(prefix)+1:], true
		}
	}
	return "", false
}

// FlagValues returns all values of a repeatable flag such as --mount.
func (in *Instruction) FlagValues(name string) []string {
	prefix := "--" + name + "="
	var out []string
	for _, f := range in.Flags {
		if strings.HasPrefix(f, prefix) {
			out = append(out, f[len(prefix):])
		}
	}
	return out
}

// Script returns the shell code a RUN instruction executes. For exec form it
// returns the -c argument of sh/bash when present, otherwise the joined argv.
func (in *Instruction) Script() string {
	if in.IsJSON {
		if len(in.JSON) >= 3 && isShell(in.JSON[0]) && in.JSON[len(in.JSON)-2] == "-c" {
			return in.JSON[len(in.JSON)-1]
		}
		return strings.Join(in.JSON, " ")
	}
	if len(in.Heredocs) == 0 {
		return in.Value
	}
	var b strings.Builder
	b.WriteString(in.Value)
	for _, h := range in.Heredocs {
		b.WriteString("\n")
		b.WriteString(h.Body)
	}
	return b.String()
}

// Words splits Value into whitespace separated words, honouring quotes.
func (in *Instruction) Words() []string { return SplitWords(in.Value) }

func isShell(s string) bool {
	switch s[strings.LastIndex(s, "/")+1:] {
	case "sh", "bash", "ash", "dash", "zsh", "ksh":
		return true
	}
	return false
}

// Stage is a build stage, starting at a FROM instruction.
type Stage struct {
	Index        int
	Name         string // lower-cased AS name, may be empty
	Image        string // base image after ARG substitution
	Platform     string
	Parent       int // index of the stage this one builds on, -1 for an external image
	From         *Instruction
	Instructions []*Instruction // all instructions of the stage, FROM included
}

// IsScratch reports whether the stage starts from the empty image.
func (s *Stage) IsScratch() bool { return strings.EqualFold(s.Image, "scratch") }

// File is a parsed Dockerfile.
type File struct {
	Path         string
	Lines        []string
	Instructions []*Instruction
	Stages       []*Stage
	GlobalArgs   map[string]string
	Escape       byte
	TrailingNL   bool

	fileIgnore map[string]bool
}

// FinalStage returns the stage that produces the image, or nil if the file
// has no FROM.
func (f *File) FinalStage() *Stage {
	if len(f.Stages) == 0 {
		return nil
	}
	return f.Stages[len(f.Stages)-1]
}

// Chain returns the stage followed by every stage it builds on, nearest first.
func (f *File) Chain(s *Stage) []*Stage {
	var out []*Stage
	seen := map[int]bool{}
	for s != nil && !seen[s.Index] {
		seen[s.Index] = true
		out = append(out, s)
		if s.Parent < 0 {
			break
		}
		s = f.Stages[s.Parent]
	}
	return out
}

// RootImage returns the external image a stage ultimately builds on.
func (f *File) RootImage(s *Stage) string {
	chain := f.Chain(s)
	return chain[len(chain)-1].Image
}

// Shipped reports whether a stage ends up in the final image, i.e. it is the
// final stage or one of its ancestors. Pure build stages return false.
func (f *File) Shipped(s *Stage) bool {
	for _, c := range f.Chain(f.FinalStage()) {
		if c.Index == s.Index {
			return true
		}
	}
	return false
}

// Ignored reports whether a rule is suppressed for an instruction, either by
// a "# hardener:ignore ID" comment directly above it or a file-wide
// "# hardener:ignore-file ID" comment.
func (f *File) Ignored(ruleID string, in *Instruction) bool {
	id := strings.ToUpper(ruleID)
	if f.fileIgnore[id] {
		return true
	}
	return in != nil && in.ignore[id]
}

var (
	directiveRe = regexp.MustCompile(`^#\s*([a-zA-Z][a-zA-Z0-9]*)\s*=\s*(\S+)\s*$`)
	ignoreRe    = regexp.MustCompile(`(?i)^#\s*hardener:ignore(-file)?\s+(.+)$`)
	ruleIDRe    = regexp.MustCompile(`(?i)\b[a-z]{2}\d{3}\b`)
	heredocRe   = regexp.MustCompile(`<<(-?)(["']?)([A-Za-z_][A-Za-z0-9_]*)(["']?)`)
)

// ParseFile reads and parses the Dockerfile at path. "-" reads stdin.
func ParseFile(path string) (*File, error) {
	var (
		data []byte
		err  error
	)
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	return Parse(path, data)
}

// Parse parses Dockerfile source. path is only used for reporting.
func Parse(path string, src []byte) (*File, error) {
	src = bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
	text := string(src)
	f := &File{
		Path:       path,
		Escape:     '\\',
		GlobalArgs: map[string]string{},
		fileIgnore: map[string]bool{},
		TrailingNL: strings.HasSuffix(text, "\n"),
	}
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return nil, fmt.Errorf("%s: empty Dockerfile", path)
	}
	f.Lines = strings.Split(text, "\n")

	// Parser directives must come before anything else.
	for _, l := range f.Lines {
		m := directiveRe.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			break
		}
		if strings.EqualFold(m[1], "escape") && m[2] == "`" {
			f.Escape = '`'
		}
	}

	var pending []string
	stage := -1
	for i := 0; i < len(f.Lines); {
		trimmed := strings.TrimSpace(f.Lines[i])
		if trimmed == "" {
			pending = nil
			i++
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			if m := ignoreRe.FindStringSubmatch(trimmed); m != nil && m[1] != "" {
				for _, id := range ruleIDs(m[2]) {
					f.fileIgnore[id] = true
				}
			} else {
				pending = append(pending, trimmed)
			}
			i++
			continue
		}

		start := i
		var logical strings.Builder
		for i < len(f.Lines) {
			t := strings.TrimRight(f.Lines[i], " \t")
			i++
			if len(t) > 0 && t[len(t)-1] == f.Escape {
				logical.WriteString(t[:len(t)-1])
				// Docker skips blank and comment lines inside a continuation.
				for i < len(f.Lines) {
					tt := strings.TrimSpace(f.Lines[i])
					if tt != "" && !strings.HasPrefix(tt, "#") {
						break
					}
					i++
				}
				continue
			}
			logical.WriteString(t)
			break
		}

		in := &Instruction{StartLine: start + 1, Stage: stage}
		line := strings.TrimSpace(logical.String())
		var kw, rest string
		if j := strings.IndexAny(line, " \t"); j >= 0 {
			kw, rest = line[:j], line[j+1:]
		} else {
			kw, rest = line, ""
		}
		in.Cmd = strings.ToUpper(kw)
		rest = strings.TrimSpace(rest)

		switch in.Cmd {
		case "FROM", "RUN", "COPY", "ADD", "HEALTHCHECK":
			for strings.HasPrefix(rest, "--") {
				j := strings.IndexAny(rest, " \t")
				if j < 0 {
					in.Flags = append(in.Flags, rest)
					rest = ""
					break
				}
				in.Flags = append(in.Flags, rest[:j])
				rest = strings.TrimSpace(rest[j:])
			}
		}
		in.Value = rest

		if in.Cmd == "RUN" || in.Cmd == "COPY" || in.Cmd == "ADD" {
			for _, m := range heredocRe.FindAllStringSubmatchIndex(rest, -1) {
				if m[0] > 0 && rest[m[0]-1] == '<' {
					continue // <<< here-string
				}
				dash := rest[m[2]:m[3]] == "-"
				name := rest[m[6]:m[7]]
				var body []string
				for i < len(f.Lines) {
					l := f.Lines[i]
					i++
					cmp := l
					if dash {
						cmp = strings.TrimLeft(l, "\t")
					}
					if cmp == name {
						break
					}
					body = append(body, l)
				}
				in.Heredocs = append(in.Heredocs, Heredoc{Name: name, Body: strings.Join(body, "\n")})
			}
		}

		in.EndLine = i
		in.Original = strings.Join(f.Lines[start:i], "\n")

		if strings.HasPrefix(in.Value, "[") {
			var argv []string
			if err := json.Unmarshal([]byte(in.Value), &argv); err == nil {
				in.IsJSON, in.JSON = true, argv
			}
		}

		if len(pending) > 0 {
			for _, c := range pending {
				if m := ignoreRe.FindStringSubmatch(c); m != nil {
					if in.ignore == nil {
						in.ignore = map[string]bool{}
					}
					for _, id := range ruleIDs(m[2]) {
						in.ignore[id] = true
					}
				}
			}
			pending = nil
		}

		switch in.Cmd {
		case "FROM":
			st, err := f.newStage(in, len(f.Stages))
			if err != nil {
				return nil, err
			}
			stage = st.Index
			in.Stage = stage
			f.Stages = append(f.Stages, st)
		case "ARG":
			if stage < 0 {
				for _, kv := range KeyValues(in) {
					f.GlobalArgs[kv.Key] = kv.Value
				}
			}
		}
		if stage >= 0 {
			f.Stages[stage].Instructions = append(f.Stages[stage].Instructions, in)
		}
		f.Instructions = append(f.Instructions, in)
	}

	if len(f.Stages) == 0 {
		return nil, fmt.Errorf("%s: no FROM instruction found", path)
	}
	return f, nil
}

func ruleIDs(s string) []string {
	if i := strings.Index(s, "--"); i >= 0 {
		s = s[:i] // anything after "--" is a free-form reason
	}
	var out []string
	for _, id := range ruleIDRe.FindAllString(s, -1) {
		out = append(out, strings.ToUpper(id))
	}
	return out
}

func (f *File) newStage(in *Instruction, idx int) (*Stage, error) {
	words := in.Words()
	if len(words) == 0 {
		return nil, fmt.Errorf("%s:%d: FROM without an image", f.Path, in.StartLine)
	}
	st := &Stage{Index: idx, Image: f.Expand(words[0]), Parent: -1, From: in}
	if len(words) >= 3 && strings.EqualFold(words[1], "as") {
		st.Name = strings.ToLower(words[2])
	}
	if p, ok := in.Flag("platform"); ok {
		st.Platform = p
	}
	ref := strings.ToLower(st.Image)
	for _, prev := range f.Stages {
		if prev.Name != "" && prev.Name == ref {
			st.Parent = prev.Index
			break
		}
	}
	return st, nil
}

var varRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::?([-+])([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// Expand substitutes global ARG defaults into s. Unknown variables are kept
// as written so callers can tell the value is not static.
func (f *File) Expand(s string) string {
	return varRe.ReplaceAllStringFunc(s, func(m string) string {
		sm := varRe.FindStringSubmatch(m)
		name := sm[1]
		if name == "" {
			name = sm[4]
		}
		val, ok := f.GlobalArgs[name]
		switch sm[2] {
		case "-":
			if !ok || val == "" {
				return sm[3]
			}
		case "+":
			if ok && val != "" {
				return sm[3]
			}
			return ""
		}
		if !ok || val == "" {
			return m
		}
		return val
	})
}

// KV is a key/value pair from ENV, ARG or LABEL.
type KV struct {
	Key, Value string
	HasValue   bool
}

// KeyValues parses ENV/ARG/LABEL arguments, including the legacy
// "ENV KEY value with spaces" form.
func KeyValues(in *Instruction) []KV {
	words := SplitWords(in.Value)
	if len(words) == 0 {
		return nil
	}
	if in.Cmd == "ENV" && !strings.Contains(words[0], "=") {
		_, rest, _ := strings.Cut(strings.TrimSpace(in.Value), words[0])
		return []KV{{Key: words[0], Value: Unquote(strings.TrimSpace(rest)), HasValue: true}}
	}
	var out []KV
	for _, w := range words {
		k, v, ok := strings.Cut(w, "=")
		out = append(out, KV{Key: k, Value: v, HasValue: ok})
	}
	return out
}

// SplitWords splits s on unquoted whitespace and removes the quotes.
func SplitWords(s string) []string {
	var (
		out   []string
		cur   strings.Builder
		quote rune
		have  bool
		esc   bool
	)
	for _, r := range s {
		switch {
		case esc:
			cur.WriteRune(r)
			esc = false
		case r == '\\' && quote != '\'':
			esc = true
			cur.WriteRune(r)
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote, have = r, true
		case r == ' ' || r == '\t' || r == '\n':
			if have || cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(r)
		}
	}
	if have || cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// Unquote strips one level of matching surrounding quotes.
func Unquote(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}
