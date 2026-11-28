package cli

import (
	"fmt"
	"os"
	"strings"

	"github.com/mella7/docker_hardener/internal/diff"
	"github.com/mella7/docker_hardener/internal/dockerfile"
	"github.com/mella7/docker_hardener/internal/fixer"
	"github.com/mella7/docker_hardener/internal/report"
	"github.com/mella7/docker_hardener/internal/rules"
)

func (a *App) fix(args []string) (int, error) {
	fs := a.flagSet("fix", "fix [flags] [Dockerfile ...]")
	write := fs.Bool("write", false, "rewrite the Dockerfile in place")
	fs.BoolVar(write, "w", false, "shorthand for --write")
	output := fs.String("output", "", "write the fixed Dockerfile to this path (single input only)")
	fs.StringVar(output, "o", "", "shorthand for --output")
	check := fs.Bool("check", false, "do not write anything, exit 1 if fixes would be applied (for CI and pre-commit)")
	only := fs.String("only", "", "comma separated rule IDs to fix, default all fixable rules")
	ignore := fs.String("ignore", "", "comma separated rule IDs to skip entirely")
	noColor := fs.Bool("no-color", false, "disable colours")

	paths, err := parse(fs, args)
	if err != nil {
		return ExitError, err
	}
	files, err := expandPaths(paths)
	if err != nil {
		return ExitError, err
	}
	if *output != "" && len(files) != 1 {
		return ExitError, fmt.Errorf("--output needs exactly one input file")
	}
	p := report.Painter(a.colorEnabled(*noColor, a.Stdout))
	ps := report.Painter(a.colorEnabled(*noColor, a.Stderr))
	opts := rules.Options{Disabled: splitList(*ignore)}
	changed := false

	for _, path := range files {
		f, err := dockerfile.ParseFile(path)
		if err != nil {
			return ExitError, err
		}
		before := rules.Lint(f, opts)
		res := fixer.Apply(f, before, splitList(*only))
		if !res.Changed() {
			fmt.Fprintf(a.Stderr, "%s: nothing to fix automatically\n", path)
			a.printManual(ps, res.Manual)
			continue
		}
		changed = true

		fixed, err := dockerfile.Parse(path, res.Fixed)
		if err != nil {
			return ExitError, fmt.Errorf("internal error: fixed %s does not parse: %w", path, err)
		}
		after := rules.Lint(fixed, opts)
		s1, g1 := rules.Score(before)
		s2, g2 := rules.Score(after)

		switch {
		case *check:
			// report only
		case *output != "":
			if err := os.WriteFile(*output, res.Fixed, 0o644); err != nil {
				return ExitError, err
			}
		case *write:
			if err := writeKeepMode(path, res.Fixed); err != nil {
				return ExitError, err
			}
		default:
			original := strings.Join(f.Lines, "\n")
			if f.TrailingNL {
				original += "\n"
			}
			printDiff(a, p, diff.Unified("a/"+path, "b/"+path, original, string(res.Fixed), 3))
		}

		verb := "Applied"
		if *check || (!*write && *output == "") {
			verb = "Would apply"
		}
		fmt.Fprintf(a.Stderr, "%s: %s %d %s. Score %s -> %s\n", path, verb, len(res.Applied),
			plural(len(res.Applied), "fix", "fixes"),
			ps.Grade(g1, fmt.Sprintf("%d (%s)", s1, g1)), ps.Grade(g2, fmt.Sprintf("%d (%s)", s2, g2)))
		a.printManual(ps, after)
	}

	if *check && changed {
		return ExitFindings, nil
	}
	if !*write && !*check && *output == "" && changed {
		fmt.Fprintln(a.Stderr, "Run again with --write to apply.")
	}
	return ExitOK, nil
}

func (a *App) printManual(p report.Painter, fs []rules.Finding) {
	if len(fs) == 0 {
		return
	}
	fmt.Fprintf(a.Stderr, "%d %s left to fix by hand:\n", len(fs), plural(len(fs), "finding", "findings"))
	for _, f := range fs {
		fmt.Fprintf(a.Stderr, "  %s %s\n", p.Severity(f.Severity, fmt.Sprintf("%-8s", f.Severity)), describeFinding(f))
	}
}

func printDiff(a *App, p report.Painter, d string) {
	for _, line := range splitKeep(d) {
		switch {
		case len(line) >= 3 && (line[:3] == "---" || line[:3] == "+++"):
			fmt.Fprint(a.Stdout, p.Paint(line, "\033[1m"))
		case len(line) > 0 && line[0] == '+':
			fmt.Fprint(a.Stdout, p.Paint(line, "\033[32m"))
		case len(line) > 0 && line[0] == '-':
			fmt.Fprint(a.Stdout, p.Paint(line, "\033[31m"))
		case len(line) >= 2 && line[:2] == "@@":
			fmt.Fprint(a.Stdout, p.Paint(line, "\033[36m"))
		default:
			fmt.Fprint(a.Stdout, line)
		}
	}
}

func splitKeep(s string) []string {
	var out []string
	for len(s) > 0 {
		i := 0
		for i < len(s) && s[i] != '\n' {
			i++
		}
		if i < len(s) {
			i++
		}
		out = append(out, s[:i])
		s = s[i:]
	}
	return out
}

func writeKeepMode(path string, data []byte) error {
	mode := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	return os.WriteFile(path, data, mode)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
