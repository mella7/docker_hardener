package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
)

func init() {
	register(&Rule{
		ID: "DH401", Name: "add-instead-of-copy", Category: "attack-surface", Severity: Medium,
		Title: "ADD used for local files",
		Description: "ADD silently extracts archives and can fetch URLs. For plain local files COPY " +
			"does the same job with no surprises.",
		Remediation: "Replace ADD with COPY. Keep ADD only for auto-extracting a local tarball.",
		CIS:         "4.9",
		AutoFix:     true,
		check:       checkAddLocal,
	})
	register(&Rule{
		ID: "DH402", Name: "apt-install-recommends", Category: "attack-surface", Severity: Low,
		Title: "apt installs recommended packages",
		Description: "Without --no-install-recommends apt pulls in packages you did not ask for. More " +
			"packages means a bigger image and more CVEs to patch.",
		Remediation: "apt-get install --no-install-recommends -y <packages>",
		CIS:         "4.3",
		AutoFix:     true,
		check:       checkAptRecommends,
	})
	register(&Rule{
		ID: "DH403", Name: "package-cache", Category: "attack-surface", Severity: Low,
		Title: "Package manager cache left in the image",
		Description: "apt lists and yum/dnf caches stay in the layer unless removed in the same RUN. " +
			"They add size and stale metadata.",
		Remediation: "End the RUN with rm -rf /var/lib/apt/lists/* (or yum/dnf clean all), or use a " +
			"BuildKit cache mount.",
		AutoFix: true,
		check:   checkPackageCache,
	})
	register(&Rule{
		ID: "DH404", Name: "update-alone", Category: "attack-surface", Severity: Medium,
		Title: "Package index updated in its own RUN",
		Description: "A RUN with only apt-get update is cached as its own layer. Later installs reuse the " +
			"stale index and keep installing old, vulnerable package versions.",
		Remediation: "Combine update and install: RUN apt-get update && apt-get install -y ...",
		CIS:         "4.7",
		check:       checkUpdateAlone,
	})
	register(&Rule{
		ID: "DH405", Name: "apk-cache", Category: "attack-surface", Severity: Low,
		Title:       "apk add without --no-cache",
		Description: "apk keeps its index in /var/cache/apk unless told not to.",
		Remediation: "apk add --no-cache <packages>",
		AutoFix:     true,
		check:       checkApkCache,
	})
	register(&Rule{
		ID: "DH406", Name: "pip-cache", Category: "attack-surface", Severity: Low,
		Title: "pip install without --no-cache-dir",
		Description: "pip keeps downloaded wheels in ~/.cache/pip, often tens of megabytes that serve no " +
			"purpose in the final image.",
		Remediation: "pip install --no-cache-dir ..., set ENV PIP_NO_CACHE_DIR=1, or use a cache mount.",
		AutoFix:     true,
		check:       checkPipCache,
	})
}

var archiveRe = regexp.MustCompile(`(?i)\.(tar|tar\.gz|tgz|tar\.bz2|tbz2?|tar\.xz|txz|tar\.zst|tzst)$`)
var addKeywordRe = regexp.MustCompile(`^(\s*)(?i:add)\b`)

func checkAddLocal(c *checkCtx) {
	for _, in := range c.all("ADD") {
		srcs := copySources(in)
		if len(srcs) == 0 {
			continue
		}
		local := true
		for _, s := range srcs {
			if isURL(s) || archiveRe.MatchString(s) || strings.HasPrefix(s, "git@") || strings.HasSuffix(s, ".git") {
				local = false
			}
		}
		if _, ok := in.Flag("checksum"); ok {
			local = false
		}
		if _, ok := in.Flag("keep-git-dir"); ok {
			local = false
		}
		if !local {
			continue
		}
		c.report(in, "use COPY for local files; ADD also extracts archives and fetches URLs", func(e Editor) {
			e.Transform(in, func(s string) string {
				return addKeywordRe.ReplaceAllStringFunc(s, func(m string) string {
					if strings.Contains(m, "add") {
						return strings.Replace(m, "add", "copy", 1)
					}
					return m[:len(m)-3] + "COPY"
				})
			})
		})
	}
}

var (
	aptInstallRe   = regexp.MustCompile(`\bapt(?:-get)?\s+(?:-\S+\s+)*install\b`)
	aptNoRecRe     = regexp.MustCompile(`--no-install-recommends|APT::Install-Recommends\s*=\s*"?(?:false|0)`)
	aptListsRe     = regexp.MustCompile(`/var/lib/apt/lists`)
	yumInstallRe   = regexp.MustCompile(`\b(?:yum|dnf|microdnf)\s+(?:-\S+\s+)*install\b`)
	yumCleanRe     = regexp.MustCompile(`\b(?:yum|dnf|microdnf)\s+clean\s+all\b|/var/cache/(?:yum|dnf)`)
	zypperRe       = regexp.MustCompile(`\bzypper\s+(?:-\S+\s+)*(?:install|in)\b`)
	zypperCleanRe  = regexp.MustCompile(`\bzypper\s+(?:-\S+\s+)*clean\b`)
	apkAddRe       = regexp.MustCompile(`\bapk\s+(?:-\S+\s+)*add\b`)
	apkNoCacheRe   = regexp.MustCompile(`--no-cache|/var/cache/apk`)
	pipInstallRe   = regexp.MustCompile(`\b(?:pip[0-9.]*|python[0-9.]*\s+-m\s+pip)\s+(?:-\S+\s+)*install\b`)
	pipNoCacheRe   = regexp.MustCompile(`--no-cache-dir|PIP_NO_CACHE_DIR`)
	pmFromYumMatch = regexp.MustCompile(`\b(yum|dnf|microdnf)\b`)
)

func checkAptRecommends(c *checkCtx) {
	for _, in := range c.runs(true) {
		if !hasCommandWithout(in.Script(), aptInstallRe, aptNoRecRe) {
			continue
		}
		var fix func(Editor)
		if fixableRun(in) {
			fix = func(e Editor) {
				e.Transform(in, func(s string) string {
					return insertFlag(s, aptInstallRe, "--no-install-recommends", aptNoRecRe)
				})
			}
		}
		c.report(in, "apt install without --no-install-recommends", fix)
	}
}

func checkPackageCache(c *checkCtx) {
	for _, in := range c.runs(true) {
		script := in.Script()
		var cleanups []string
		if aptInstallRe.MatchString(script) && !aptListsRe.MatchString(script) &&
			!cacheMounted(in, "/var/lib/apt", "/var/cache/apt") {
			cleanups = append(cleanups, "rm -rf /var/lib/apt/lists/*")
		}
		if yumInstallRe.MatchString(script) && !yumCleanRe.MatchString(script) &&
			!cacheMounted(in, "/var/cache/yum", "/var/cache/dnf") {
			pm := pmFromYumMatch.FindString(yumInstallRe.FindString(script))
			cleanups = append(cleanups, pm+" clean all")
		}
		if zypperRe.MatchString(script) && !zypperCleanRe.MatchString(script) {
			cleanups = append(cleanups, "zypper clean --all")
		}
		if len(cleanups) == 0 {
			continue
		}
		var fix func(Editor)
		if fixableRun(in) {
			fix = func(e Editor) {
				e.Transform(in, func(s string) string {
					for _, cmd := range cleanups {
						s = appendCommand(s, c.f.Escape, cmd)
					}
					return s
				})
			}
		}
		c.report(in, fmt.Sprintf("package cache is not cleaned in the same RUN (add: %s)", strings.Join(cleanups, " && ")), fix)
	}
}

func checkUpdateAlone(c *checkCtx) {
	for _, in := range c.runs(false) {
		var aptUpdate, aptInstall, apkUpdate, apkAdd bool
		for _, cmd := range Commands(in.Script()) {
			sub := cmd.Sub()
			switch cmd.Name {
			case "apt", "apt-get":
				switch sub {
				case "update":
					aptUpdate = true
				case "install", "upgrade", "dist-upgrade", "full-upgrade":
					aptInstall = true
				}
			case "apk":
				switch sub {
				case "update":
					apkUpdate = true
				case "add", "upgrade":
					apkAdd = true
				}
			}
		}
		switch {
		case aptUpdate && !aptInstall:
			c.report(in, "apt-get update without an install in the same RUN leaves a stale index cached", nil)
		case apkUpdate && !apkAdd:
			c.report(in, "apk update on its own is cached as a stale layer; use apk add --no-cache", nil)
		}
	}
}

func checkApkCache(c *checkCtx) {
	for _, in := range c.runs(true) {
		if cacheMounted(in, "/var/cache/apk") || !hasCommandWithout(in.Script(), apkAddRe, apkNoCacheRe) {
			continue
		}
		var fix func(Editor)
		if fixableRun(in) {
			fix = func(e Editor) {
				e.Transform(in, func(s string) string { return insertFlag(s, apkAddRe, "--no-cache", apkNoCacheRe) })
			}
		}
		c.report(in, "apk add without --no-cache", fix)
	}
}

func envInChain(f *dockerfile.File, s *dockerfile.Stage, key string) bool {
	for _, st := range f.Chain(s) {
		for _, in := range st.Instructions {
			if in.Cmd != "ENV" {
				continue
			}
			for _, kv := range dockerfile.KeyValues(in) {
				if strings.EqualFold(kv.Key, key) {
					return true
				}
			}
		}
	}
	return false
}

func checkPipCache(c *checkCtx) {
	for _, in := range c.runs(true) {
		if cacheMounted(in, ".cache/pip") || envInChain(c.f, c.f.Stages[in.Stage], "PIP_NO_CACHE_DIR") {
			continue
		}
		if !hasCommandWithout(in.Script(), pipInstallRe, pipNoCacheRe) {
			continue
		}
		var fix func(Editor)
		if fixableRun(in) {
			fix = func(e Editor) {
				e.Transform(in, func(s string) string { return insertFlag(s, pipInstallRe, "--no-cache-dir", pipNoCacheRe) })
			}
		}
		c.report(in, "pip install without --no-cache-dir", fix)
	}
}
