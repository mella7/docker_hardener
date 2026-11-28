package rules

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
)

func init() {
	register(&Rule{
		ID: "DH501", Name: "no-healthcheck", Category: "runtime", Severity: Low,
		Title: "No HEALTHCHECK",
		Description: "Without a HEALTHCHECK, Docker and Swarm only know whether the process exists, not " +
			"whether it works. Kubernetes ignores HEALTHCHECK and uses probes instead: if that is where the " +
			"image runs, define liveness/readiness probes and suppress this rule.",
		Remediation: "HEALTHCHECK --interval=30s --timeout=3s CMD [\"/app\", \"healthcheck\"] " +
			"(prefer a binary already in the image over installing curl).",
		CIS:   "4.6",
		check: checkHealthcheck,
	})
	register(&Rule{
		ID: "DH502", Name: "missing-pipefail", Category: "runtime", Severity: Low,
		Title: "Pipe without pipefail",
		Description: "By default a RUN with a pipe only fails if the last command fails. " +
			"curl https://... | tar xz succeeds even when the download returned an error page.",
		Remediation: "Add SHELL [\"/bin/bash\", \"-o\", \"pipefail\", \"-c\"] (or /bin/ash on Alpine) " +
			"after FROM, or start the RUN with set -o pipefail.",
		AutoFix: true,
		check:   checkPipefail,
	})
}

func checkHealthcheck(c *checkCtx) {
	final := c.f.FinalStage()
	for _, st := range c.f.Chain(final) {
		for _, in := range st.Instructions {
			if in.Cmd == "HEALTHCHECK" {
				return
			}
		}
	}
	c.report(final.From, "final image has no HEALTHCHECK", nil)
}

var setPipefailRe = regexp.MustCompile(`\bset\s+(?:-[a-z]*o\s+pipefail|-o\s+pipefail|.*\bpipefail\b)`)

func checkPipefail(c *checkCtx) {
	for _, s := range c.f.Stages {
		if imageFamily(c.f.RootImage(s)) == famWindows {
			continue // cmd and PowerShell have no pipefail
		}
		var shellSet, shellHasPipefail bool
		chain := c.f.Chain(s)
		for i := len(chain) - 1; i >= 1; i-- { // ancestors, oldest first
			for _, in := range chain[i].Instructions {
				if in.Cmd == "SHELL" {
					shellSet, shellHasPipefail = true, strings.Contains(in.Value, "pipefail") || !posixShell(in)
				}
			}
		}
		for _, in := range s.Instructions {
			if in.Cmd == "SHELL" {
				shellSet, shellHasPipefail = true, strings.Contains(in.Value, "pipefail") || !posixShell(in)
				continue
			}
			if in.Cmd != "RUN" || in.IsJSON || shellHasPipefail {
				continue
			}
			script := in.Script()
			if setPipefailRe.MatchString(script) || !hasPipe(script) {
				continue
			}
			var fix func(Editor)
			if shell := pipefailShell(c.f.RootImage(s)); shell != "" && !shellSet {
				from := s.From
				fix = func(e Editor) {
					if e.Once(fmt.Sprintf("DH502:%d", from.StartLine)) {
						e.InsertAfter(from.EndLine, shell)
					}
				}
			}
			c.report(in, "RUN uses a pipe but a failure on the left side would be ignored", fix)
		}
	}
}

func hasPipe(script string) bool {
	for _, p := range ParseShell(script) {
		if len(p) > 1 {
			return true
		}
	}
	return false
}

// posixShell reports whether a SHELL instruction selects a POSIX shell. For
// anything else (PowerShell, cmd) pipefail does not apply.
func posixShell(in *dockerfile.Instruction) bool {
	if !in.IsJSON || len(in.JSON) == 0 {
		return true
	}
	switch path.Base(strings.ReplaceAll(in.JSON[0], "\\", "/")) {
	case "sh", "bash", "ash", "dash", "zsh", "ksh":
		return true
	}
	return false
}
