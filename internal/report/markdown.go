package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/mella7/docker_hardener/internal/rules"
)

var mdEscaper = strings.NewReplacer("|", `\|`, "\n", " ", "<", "&lt;", ">", "&gt;")

// Markdown writes a report meant for PR comments and job summaries.
func Markdown(w io.Writer, results []FileResult) error {
	fmt.Fprintln(w, "## docker-hardener")
	for _, r := range results {
		fmt.Fprintln(w)
		if r.Error != "" {
			fmt.Fprintf(w, "### `%s`\n\n**Error:** %s\n", r.Path, mdEscaper.Replace(r.Error))
			continue
		}
		fmt.Fprintf(w, "### `%s` - score %d/100 (%s)\n\n", r.Path, r.Score, r.Grade)
		if len(r.Findings) == 0 {
			fmt.Fprintln(w, "No findings.")
			continue
		}
		fmt.Fprintln(w, "| Severity | Rule | Line | Finding | Auto-fix |")
		fmt.Fprintln(w, "|----------|------|-----:|---------|:--------:|")
		fixable := 0
		sorted := append([]rules.Finding(nil), r.Findings...)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Severity > sorted[j].Severity })
		for _, f := range sorted {
			fix := ""
			if f.Fixable {
				fix = "yes"
				fixable++
			}
			fmt.Fprintf(w, "| %s | [%s](%s%s) `%s` | %d | %s | %s |\n",
				f.Severity, f.RuleID, rulesDocURL, strings.ToLower(f.RuleID), f.Name,
				f.Line, mdEscaper.Replace(f.Message), fix)
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "%s", plainSummary(r.Findings))
		if fixable > 0 {
			fmt.Fprintf(w, ". %d can be fixed with `docker-hardener fix %s --write`", fixable, r.Path)
		}
		fmt.Fprintln(w, ".")
	}
	return nil
}

func plainSummary(fs []rules.Finding) string {
	counts := rules.Counts(fs)
	var parts []string
	for s := rules.Critical; s >= rules.Info; s-- {
		if n := counts[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s))
		}
	}
	return fmt.Sprintf("%d %s: %s", len(fs), plural(len(fs), "finding"), strings.Join(parts, ", "))
}
