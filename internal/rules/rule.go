// Package rules contains the Dockerfile checks, the engine that runs them
// and the hardening score.
package rules

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
)

// Severity of a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string { return severityNames[s] }

// MarshalJSON encodes the severity as its name.
func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

// ParseSeverity accepts a severity name (case-insensitive) or "none".
func ParseSeverity(s string) (Severity, bool, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "none" || s == "never" {
		return 0, false, nil
	}
	for i, n := range severityNames {
		if n == s {
			return Severity(i), true, nil
		}
	}
	return 0, false, fmt.Errorf("unknown severity %q (use info, low, medium, high, critical or none)", s)
}

// Editor is implemented by the fixer. Rules describe their fixes in terms of
// these two operations so they never touch the file directly.
type Editor interface {
	// Transform rewrites the source text of an instruction. Several
	// transforms on the same instruction are applied in order.
	Transform(in *dockerfile.Instruction, fn func(string) string)
	// InsertAfter inserts lines after the given 1-based line.
	InsertAfter(line int, lines ...string)
	// Once returns true the first time it is called with a key, so a fix
	// shared by several findings is only applied once.
	Once(key string) bool
}

// Rule is a single check.
type Rule struct {
	ID          string
	Name        string
	Category    string
	Severity    Severity
	Title       string
	Description string
	Remediation string
	CIS         string // CIS Docker Benchmark recommendation, if any
	AutoFix     bool   // the rule can fix at least some of its findings

	check func(c *checkCtx)
}

// Finding is a rule violation at a location.
type Finding struct {
	RuleID   string   `json:"rule"`
	Name     string   `json:"name"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	EndLine  int      `json:"end_line"`
	Fixable  bool     `json:"fixable"`

	Rule *Rule                   `json:"-"`
	Fix  func(Editor)            `json:"-"`
	In   *dockerfile.Instruction `json:"-"`
}

type checkCtx struct {
	f    *dockerfile.File
	rule *Rule
	opts Options
	out  []Finding
}

func (c *checkCtx) report(in *dockerfile.Instruction, msg string, fix func(Editor)) {
	if c.f.Ignored(c.rule.ID, in) {
		return
	}
	c.out = append(c.out, Finding{
		RuleID:   c.rule.ID,
		Name:     c.rule.Name,
		Severity: c.rule.Severity,
		Message:  msg,
		File:     c.f.Path,
		Line:     in.StartLine,
		EndLine:  in.EndLine,
		Fixable:  fix != nil,
		Rule:     c.rule,
		Fix:      fix,
		In:       in,
	})
}

func (c *checkCtx) runs(shippedOnly bool) []*dockerfile.Instruction {
	var out []*dockerfile.Instruction
	for _, s := range c.f.Stages {
		if shippedOnly && !c.f.Shipped(s) {
			continue
		}
		for _, in := range s.Instructions {
			if in.Cmd == "RUN" {
				out = append(out, in)
			}
		}
	}
	return out
}

func (c *checkCtx) all(cmds ...string) []*dockerfile.Instruction {
	var out []*dockerfile.Instruction
	for _, in := range c.f.Instructions {
		for _, cmd := range cmds {
			if in.Cmd == cmd {
				out = append(out, in)
			}
		}
	}
	return out
}

// Options control a lint run.
type Options struct {
	// Disabled rule IDs.
	Disabled map[string]bool
	// ContextDir is the build context, used to look for .dockerignore.
	// Defaults to the Dockerfile's directory.
	ContextDir string
}

var registry []*Rule

func register(r *Rule) { registry = append(registry, r) }

// All returns every rule, ordered by ID.
func All() []*Rule {
	out := append([]*Rule(nil), registry...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Lookup finds a rule by ID or name.
func Lookup(idOrName string) *Rule {
	for _, r := range registry {
		if strings.EqualFold(r.ID, idOrName) || strings.EqualFold(r.Name, idOrName) {
			return r
		}
	}
	return nil
}

// Lint runs all enabled rules against f.
func Lint(f *dockerfile.File, opts Options) []Finding {
	if opts.ContextDir == "" && f.Path != "-" && f.Path != "" {
		opts.ContextDir = filepath.Dir(f.Path)
	}
	var out []Finding
	for _, r := range All() {
		if opts.Disabled[r.ID] {
			continue
		}
		c := &checkCtx{f: f, rule: r, opts: opts}
		r.check(c)
		out = append(out, c.out...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// Share of the remaining score each finding takes away.
var weights = map[Severity]float64{Critical: 0.35, High: 0.20, Medium: 0.08, Low: 0.03, Info: 0}

// Score turns findings into a 0-100 hardening score and a letter grade.
//
// Every finding removes a share of what is left (one high finding: 80, two:
// 64), so the score never hits zero and fixing anything always moves it.
// Repeated findings of the same rule count at most twice, so one noisy rule
// cannot sink an otherwise solid Dockerfile.
func Score(findings []Finding) (int, string) {
	perRule := map[string]int{}
	s := 1.0
	for _, f := range findings {
		perRule[f.RuleID]++
		if perRule[f.RuleID] <= 2 {
			s *= 1 - weights[f.Severity]
		}
	}
	score := int(math.Round(100 * s))
	return score, Grade(score)
}

// Grade maps a score to a letter.
func Grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 60:
		return "D"
	}
	return "F"
}

// Counts tallies findings by severity.
func Counts(findings []Finding) map[Severity]int {
	out := map[Severity]int{}
	for _, f := range findings {
		out[f.Severity]++
	}
	return out
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
