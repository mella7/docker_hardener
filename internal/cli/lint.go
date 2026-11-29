package cli

import (
	"bytes"
	"fmt"
	"os"
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
	"github.com/mella7/docker_hardener/internal/report"
	"github.com/mella7/docker_hardener/internal/rules"
)

func (a *App) lint(args []string) (int, error) {
	fs := a.flagSet("lint", "lint [flags] [Dockerfile|dir ...]")
	format := fs.String("format", "text", "output format: "+strings.Join(report.Formats, ", "))
	fs.StringVar(format, "f", "text", "shorthand for --format")
	failOn := fs.String("fail-on", "high", "exit 1 if a finding is at or above this severity (info, low, medium, high, critical, none)")
	minScore := fs.Int("min-score", 0, "exit 1 if any file scores below this (0-100)")
	ignore := fs.String("ignore", "", "comma separated rule IDs to skip, e.g. DH202,DH501")
	contextDir := fs.String("context", "", "build context directory, used to find .dockerignore (default: the Dockerfile's directory)")
	output := fs.String("output", "", "write the report to a file instead of stdout")
	fs.StringVar(output, "o", "", "shorthand for --output")
	minSev := fs.String("min-severity", "info", "hide findings below this severity (the score still counts them)")
	noColor := fs.Bool("no-color", false, "disable colours (NO_COLOR is honoured too)")

	paths, err := parse(fs, args)
	if err != nil {
		return ExitError, err
	}
	threshold, enabled, err := rules.ParseSeverity(*failOn)
	if err != nil {
		return ExitError, err
	}
	hideBelow, _, err := rules.ParseSeverity(*minSev)
	if err != nil {
		return ExitError, err
	}
	files, err := expandPaths(paths)
	if err != nil {
		return ExitError, err
	}

	opts := rules.Options{Disabled: splitList(*ignore), ContextDir: *contextDir}
	results := lintFiles(files, opts)
	for i := range results {
		kept := results[i].Findings[:0]
		for _, f := range results[i].Findings {
			if f.Severity >= hideBelow {
				kept = append(kept, f)
			}
		}
		results[i].Findings = kept
	}

	if *output != "" {
		var buf bytes.Buffer
		if err := report.Write(&buf, *format, results, false, a.Build.Version); err != nil {
			return ExitError, err
		}
		if err := os.WriteFile(*output, buf.Bytes(), 0o644); err != nil {
			return ExitError, err
		}
	} else if err := report.Write(a.Stdout, *format, results, a.colorEnabled(*noColor, a.Stdout), a.Build.Version); err != nil {
		return ExitError, err
	}

	code := ExitOK
	for _, r := range results {
		if r.Error != "" {
			return ExitError, nil
		}
		if r.Score < *minScore {
			code = ExitFindings
		}
		for _, f := range r.Findings {
			if enabled && f.Severity >= threshold {
				code = ExitFindings
			}
		}
	}
	return code, nil
}

func lintFiles(paths []string, opts rules.Options) []report.FileResult {
	var out []report.FileResult
	for _, p := range paths {
		r := report.FileResult{Path: p}
		f, err := dockerfile.ParseFile(p)
		if err != nil {
			r.Error = err.Error()
			out = append(out, r)
			continue
		}
		if p == "-" {
			r.Path = "stdin"
		}
		r.Source = f
		r.Findings = rules.Lint(f, opts)
		r.Score, r.Grade = rules.Score(r.Findings)
		out = append(out, r)
	}
	return out
}

func describeFinding(f rules.Finding) string {
	return fmt.Sprintf("line %-4d %s  %s", f.Line, f.RuleID, f.Message)
}
