package rules

import (
	"path"
	"regexp"
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
)

// Command is one simple shell command inside a RUN instruction.
type Command struct {
	Name string   // program base name, e.g. "apt-get"
	Args []string // arguments without the program name
	Sudo bool     // command was prefixed with sudo
	Raw  string
}

// Has reports whether any argument equals one of the given values.
func (c Command) Has(args ...string) bool {
	for _, a := range c.Args {
		for _, want := range args {
			if a == want {
				return true
			}
		}
	}
	return false
}

// Sub returns the first non-flag argument (the subcommand for apt, apk, pip...).
func (c Command) Sub() string {
	for _, a := range c.Args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

// Pipeline is a list of commands connected with |.
type Pipeline []Command

// ParseShell splits a script into pipelines of simple commands. It is a best
// effort tokenizer: quotes are honoured, everything else is taken literally.
func ParseShell(script string) []Pipeline {
	var (
		out   []Pipeline
		cur   Pipeline
		buf   strings.Builder
		quote rune
		esc   bool
	)
	flushCmd := func() {
		if c, ok := makeCommand(buf.String()); ok {
			cur = append(cur, c)
		}
		buf.Reset()
	}
	flushPipe := func() {
		flushCmd()
		if len(cur) > 0 {
			out = append(out, cur)
		}
		cur = nil
	}
	rs := []rune(script)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case esc:
			esc = false
			buf.WriteRune(r)
		case r == '\\' && quote != '\'':
			esc = true
			buf.WriteRune(r)
		case quote != 0:
			if r == quote {
				quote = 0
			}
			buf.WriteRune(r)
		case r == '"' || r == '\'':
			quote = r
			buf.WriteRune(r)
		case r == ';' || r == '\n':
			flushPipe()
		case r == '&':
			if i+1 < len(rs) && rs[i+1] == '&' {
				i++
			}
			flushPipe()
		case r == '|':
			if i+1 < len(rs) && rs[i+1] == '|' {
				i++
				flushPipe()
			} else {
				flushCmd()
			}
		default:
			buf.WriteRune(r)
		}
	}
	flushPipe()
	return out
}

var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

var shellKeywords = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true,
	"do": true, "done": true, "while": true, "until": true, "!": true,
	"(": true, ")": true, "{": true, "}": true,
}

func makeCommand(raw string) (Command, bool) {
	words := dockerfile.SplitWords(raw)
	c := Command{Raw: strings.TrimSpace(raw)}
	for len(words) > 0 {
		w := words[0]
		switch {
		case shellKeywords[w] || assignRe.MatchString(w):
			words = words[1:]
		case strings.HasPrefix(w, "(") && len(w) > 1:
			words[0] = w[1:]
		case w == "sudo":
			c.Sudo = true
			words = words[1:]
			for len(words) > 0 && strings.HasPrefix(words[0], "-") {
				flag := words[0]
				words = words[1:]
				if (flag == "-u" || flag == "-g") && len(words) > 0 {
					words = words[1:]
				}
			}
		case w == "env" || w == "exec" || w == "nohup" || w == "time" || w == "command":
			words = words[1:]
			for len(words) > 0 && (strings.HasPrefix(words[0], "-") || assignRe.MatchString(words[0])) {
				words = words[1:]
			}
		default:
			c.Name = path.Base(w)
			c.Args = words[1:]
			return c, true
		}
	}
	if c.Sudo {
		c.Name = "sudo"
		return c, true
	}
	return c, false
}

// Commands flattens all pipelines of a script.
func Commands(script string) []Command {
	var out []Command
	for _, p := range ParseShell(script) {
		out = append(out, p...)
	}
	return out
}

// segment is a command inside raw instruction text, located by a regexp
// match on the command keyword. It spans up to the next shell separator.
type segment struct {
	start, kwEnd, end int
}

var separatorRe = regexp.MustCompile(`&&|\|\||;|\|`)

func findSegments(text string, re *regexp.Regexp) []segment {
	var out []segment
	for _, m := range re.FindAllStringIndex(text, -1) {
		end := len(text)
		if loc := separatorRe.FindStringIndex(text[m[1]:]); loc != nil {
			end = m[1] + loc[0]
		}
		out = append(out, segment{m[0], m[1], end})
	}
	return out
}

// hasCommandWithout reports whether text contains a command matched by kw
// that lacks every one of the given markers.
func hasCommandWithout(text string, kw *regexp.Regexp, markers ...*regexp.Regexp) bool {
	for _, s := range findSegments(text, kw) {
		if !anyMatch(text[s.start:s.end], markers) {
			return true
		}
	}
	return false
}

// insertFlag adds flag right after every kw match whose command does not
// already carry one of the markers.
func insertFlag(text string, kw *regexp.Regexp, flag string, markers ...*regexp.Regexp) string {
	segs := findSegments(text, kw)
	for i := len(segs) - 1; i >= 0; i-- {
		s := segs[i]
		if anyMatch(text[s.start:s.end], markers) {
			continue
		}
		text = text[:s.kwEnd] + " " + flag + text[s.kwEnd:]
	}
	return text
}

func anyMatch(s string, res []*regexp.Regexp) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// appendCommand chains cmd to the end of a RUN instruction, continuing the
// existing line-continuation style when the instruction is multi-line.
func appendCommand(original string, escape byte, cmd string) string {
	original = strings.TrimRight(original, " \t")
	lines := strings.Split(original, "\n")
	if len(lines) == 1 {
		return original + " && " + cmd
	}
	last := lines[len(lines)-1]
	indent := last[:len(last)-len(strings.TrimLeft(last, " \t"))]
	if indent == "" {
		indent = "    "
	}
	// Follow the file's style: "foo && \" (operator at the end of the
	// line) or "\n    && foo" (operator at the start).
	for _, l := range lines[:len(lines)-1] {
		t := strings.TrimRight(strings.TrimSuffix(strings.TrimRight(l, " \t"), string(escape)), " \t")
		if strings.HasSuffix(t, "&&") {
			return original + " && " + string(escape) + "\n" + indent + cmd
		}
	}
	return original + " " + string(escape) + "\n" + indent + "&& " + cmd
}

// fixableRun reports whether a RUN can be rewritten safely as text: shell
// form, no heredoc, and no trailing shell comment that would swallow an
// appended command.
func fixableRun(in *dockerfile.Instruction) bool {
	if in.IsJSON || len(in.Heredocs) > 0 {
		return false
	}
	lines := strings.Split(in.Original, "\n")
	return !strings.Contains(lines[len(lines)-1], " #")
}

// cacheMounted reports whether the RUN uses a BuildKit cache mount whose
// target contains one of the given paths.
func cacheMounted(in *dockerfile.Instruction, paths ...string) bool {
	for _, m := range in.FlagValues("mount") {
		if !strings.Contains(m, "type=cache") {
			continue
		}
		for _, p := range paths {
			if strings.Contains(m, p) {
				return true
			}
		}
	}
	return false
}
