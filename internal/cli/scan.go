package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/mella7/docker_hardener/internal/report"
	"github.com/mella7/docker_hardener/internal/rules"
	"github.com/mella7/docker_hardener/internal/scan"
)

var trivyToSeverity = map[string]rules.Severity{
	"CRITICAL": rules.Critical, "HIGH": rules.High, "MEDIUM": rules.Medium, "LOW": rules.Low, "UNKNOWN": rules.Info,
}

func (a *App) scan(args []string) (int, error) {
	fs := a.flagSet("scan", "scan [flags] IMAGE")
	failOn := fs.String("fail-on", "critical", "exit 1 if a vulnerability is at or above this severity (low, medium, high, critical, none)")
	format := fs.String("format", "text", "output format: text or json")
	fs.StringVar(format, "f", "text", "shorthand for --format")
	limit := fs.Int("limit", 15, "how many vulnerabilities to list in text output (0 = all)")
	ignoreUnfixed := fs.Bool("ignore-unfixed", false, "only report vulnerabilities that have a fixed version")
	severity := fs.String("severity", "", "only report these Trivy severities, e.g. HIGH,CRITICAL")
	trivy := fs.String("trivy", "trivy", "path to the trivy binary")
	timeout := fs.Duration("timeout", 10*time.Minute, "give up after this long")
	noColor := fs.Bool("no-color", false, "disable colours")

	pos, err := parse(fs, args)
	if err != nil {
		return ExitError, err
	}
	if len(pos) != 1 {
		fs.Usage()
		return ExitError, fmt.Errorf("expected exactly one image, got %d", len(pos))
	}
	threshold, enabled, err := rules.ParseSeverity(*failOn)
	if err != nil {
		return ExitError, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	rep, err := scan.Run(ctx, pos[0], scan.Options{Trivy: *trivy, IgnoreUnfixed: *ignoreUnfixed, Severities: *severity})
	if err != nil {
		return ExitError, err
	}

	switch *format {
	case "json":
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return ExitError, err
		}
	case "text", "":
		a.printScan(report.Painter(a.colorEnabled(*noColor, a.Stdout)), rep, *limit)
	default:
		return ExitError, fmt.Errorf("unknown format %q (use text or json)", *format)
	}

	if enabled && rep.AtLeast(strings.ToUpper(threshold.String())) > 0 {
		return ExitFindings, nil
	}
	return ExitOK, nil
}

func (a *App) printScan(p report.Painter, rep *scan.Report, limit int) {
	w := a.Stdout
	fmt.Fprintln(w, p.Paint(rep.Image, "\033[1m"))
	total := len(rep.Vulnerabilities)
	if total == 0 {
		fmt.Fprintln(w, "  "+p.Paint("no known vulnerabilities", "\033[32m"))
		return
	}
	var parts []string
	for _, sev := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} {
		if n := rep.Counts[sev]; n > 0 {
			parts = append(parts, p.Severity(trivyToSeverity[sev], fmt.Sprintf("%d %s", n, strings.ToLower(sev))))
		}
	}
	fmt.Fprintf(w, "  %d vulnerabilities: %s\n", total, strings.Join(parts, ", "))
	fmt.Fprintf(w, "  %d of them have a fixed version available\n\n", rep.Fixable)

	shown := rep.Vulnerabilities
	if limit > 0 && len(shown) > limit {
		shown = shown[:limit]
	}
	idW, pkgW := len("ID"), len("PACKAGE")
	for _, v := range shown {
		idW, pkgW = max(idW, len(v.ID)), max(pkgW, len(v.Package))
	}
	fmt.Fprintf(w, "  %-8s  %-*s  %-*s  %-20s  %s\n", "SEVERITY", idW, "ID", pkgW, "PACKAGE", "INSTALLED", "FIXED IN")
	for _, v := range shown {
		fixed := v.Fixed
		if fixed == "" {
			fixed = p.Paint("no fix yet", "\033[2m")
		}
		fmt.Fprintf(w, "  %s  %-*s  %-*s  %-20s  %s\n",
			p.Severity(trivyToSeverity[v.Severity], fmt.Sprintf("%-8s", v.Severity)),
			idW, v.ID, pkgW, v.Package, truncate(v.Installed, 20), fixed)
	}
	if len(shown) < total {
		fmt.Fprintf(w, "  ... and %d more (use --limit 0 or --format json)\n", total-len(shown))
	}
	if rep.Fixable > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "  Most fixed versions arrive by rebuilding on a fresh base image tag. Rebuild with")
		fmt.Fprintln(w, "  --pull --no-cache, or move to a slimmer base (distroless, -slim, alpine) to drop packages entirely.")
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}
