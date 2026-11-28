package report

import (
	"fmt"
	"io"
	"strings"

	"github.com/mella7/docker_hardener/internal/rules"
)

const (
	reset   = "\033[0m"
	bold    = "\033[1m"
	dim     = "\033[2m"
	red     = "\033[31m"
	green   = "\033[32m"
	yellow  = "\033[33m"
	magenta = "\033[35m"
	cyan    = "\033[36m"
)

// Painter wraps ANSI colouring so it can be switched off in one place.
type Painter bool

// Paint wraps s in the given codes when colour is on.
func (p Painter) Paint(s string, codes ...string) string {
	if !p || len(codes) == 0 {
		return s
	}
	return strings.Join(codes, "") + s + reset
}

// Severity colours a severity label.
func (p Painter) Severity(s rules.Severity, label string) string {
	switch s {
	case rules.Critical:
		return p.Paint(label, bold, magenta)
	case rules.High:
		return p.Paint(label, bold, red)
	case rules.Medium:
		return p.Paint(label, yellow)
	case rules.Low:
		return p.Paint(label, cyan)
	}
	return p.Paint(label, dim)
}

// Grade colours a score line.
func (p Painter) Grade(grade, s string) string {
	switch grade {
	case "A", "B":
		return p.Paint(s, bold, green)
	case "C", "D":
		return p.Paint(s, bold, yellow)
	}
	return p.Paint(s, bold, red)
}

// Text writes a human readable report.
func Text(w io.Writer, results []FileResult, color bool) error {
	p := Painter(color)
	for i, r := range results {
		if i > 0 {
			fmt.Fprintln(w)
		}
		fmt.Fprintln(w, p.Paint(r.Path, bold))
		if r.Error != "" {
			fmt.Fprintf(w, "  %s %s\n", p.Paint("error:", bold, red), r.Error)
			continue
		}
		if len(r.Findings) == 0 {
			fmt.Fprintf(w, "  %s\n", p.Paint("no findings", green))
		}
		lastLine := 0
		for _, f := range r.Findings {
			if f.Line != lastLine {
				lastLine = f.Line
				fmt.Fprintf(w, "\n  %s %s\n", p.Paint(fmt.Sprintf("%4d |", f.Line), dim), snippet(r, f.Line))
			}
			label := fmt.Sprintf("%-8s", strings.ToUpper(f.Severity.String()))
			fixable := ""
			if f.Fixable {
				fixable = "  " + p.Paint("[fixable]", green)
			}
			fmt.Fprintf(w, "         %s %s  %s%s\n", p.Severity(f.Severity, label), p.Paint(f.RuleID, bold), f.Message, fixable)
		}
		fmt.Fprintln(w)
		if len(r.Findings) > 0 {
			fmt.Fprintf(w, "  %s\n", summary(p, r.Findings))
		}
		fmt.Fprintf(w, "  %s\n", p.Grade(r.Grade, fmt.Sprintf("Hardening score: %d/100 (%s)", r.Score, r.Grade)))
	}
	return nil
}

func snippet(r FileResult, line int) string {
	if r.Source == nil || line < 1 || line > len(r.Source.Lines) {
		return ""
	}
	s := strings.TrimSpace(r.Source.Lines[line-1])
	if len(s) > 100 {
		s = s[:97] + "..."
	}
	return s
}

func summary(p Painter, fs []rules.Finding) string {
	if len(fs) == 0 {
		return "0 findings"
	}
	counts := rules.Counts(fs)
	var parts []string
	for s := rules.Critical; s >= rules.Info; s-- {
		if n := counts[s]; n > 0 {
			parts = append(parts, p.Severity(s, fmt.Sprintf("%d %s", n, s)))
		}
	}
	fixable := 0
	for _, f := range fs {
		if f.Fixable {
			fixable++
		}
	}
	out := fmt.Sprintf("%d %s: %s", len(fs), plural(len(fs), "finding"), strings.Join(parts, ", "))
	if fixable > 0 {
		out += fmt.Sprintf(" - %d auto-fixable, run `docker-hardener fix`", fixable)
	}
	return out
}

func plural(n int, s string) string {
	if n == 1 {
		return s
	}
	return s + "s"
}
