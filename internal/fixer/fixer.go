// Package fixer applies the automatic fixes attached to findings. Edits are
// done on the original text, line by line, so comments, spacing and
// everything the fixes do not touch stay exactly as they were.
package fixer

import (
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
	"github.com/mella7/docker_hardener/internal/rules"
)

// Result of a fix run.
type Result struct {
	Fixed   []byte
	Applied []rules.Finding // findings whose fix was applied
	Manual  []rules.Finding // findings that need a human
}

// Changed reports whether the output differs from the input.
func (r Result) Changed() bool { return len(r.Applied) > 0 }

// Apply fixes every fixable finding. If only is non-empty, just those rule IDs
// are fixed.
func Apply(f *dockerfile.File, findings []rules.Finding, only map[string]bool) Result {
	e := &editor{
		transforms: map[*dockerfile.Instruction][]func(string) string{},
		inserts:    map[int][]string{},
		once:       map[string]bool{},
	}
	var res Result
	for _, fd := range findings {
		if fd.Fix == nil || (len(only) > 0 && !only[fd.RuleID]) {
			res.Manual = append(res.Manual, fd)
			continue
		}
		fd.Fix(e)
		res.Applied = append(res.Applied, fd)
	}
	res.Fixed = []byte(e.render(f))
	return res
}

type editor struct {
	transforms map[*dockerfile.Instruction][]func(string) string
	inserts    map[int][]string
	once       map[string]bool
}

func (e *editor) Transform(in *dockerfile.Instruction, fn func(string) string) {
	e.transforms[in] = append(e.transforms[in], fn)
}

func (e *editor) InsertAfter(line int, lines ...string) {
	e.inserts[line] = append(e.inserts[line], lines...)
}

func (e *editor) Once(key string) bool {
	if e.once[key] {
		return false
	}
	e.once[key] = true
	return true
}

func (e *editor) render(f *dockerfile.File) string {
	starts := map[int]*dockerfile.Instruction{}
	for in := range e.transforms {
		starts[in.StartLine] = in
	}
	var out []string
	for n := 1; n <= len(f.Lines); n++ {
		if in, ok := starts[n]; ok {
			text := in.Original
			for _, fn := range e.transforms[in] {
				text = fn(text)
			}
			out = append(out, strings.Split(text, "\n")...)
			for ; n < in.EndLine; n++ {
				out = append(out, e.inserts[n]...)
			}
		} else {
			out = append(out, f.Lines[n-1])
		}
		out = append(out, e.inserts[n]...)
	}
	s := strings.Join(out, "\n")
	if f.TrailingNL {
		s += "\n"
	}
	return s
}
