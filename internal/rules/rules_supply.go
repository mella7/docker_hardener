package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
)

func init() {
	register(&Rule{
		ID: "DH201", Name: "latest-tag", Category: "supply-chain", Severity: Medium,
		Title: "Base image uses latest or no tag",
		Description: "An untagged or :latest base image changes under you. Builds stop being reproducible " +
			"and a new major version, or a compromised push, lands in production without anyone deciding it should.",
		Remediation: "Pin an explicit version tag (python:3.12-slim), ideally plus a digest.",
		CIS:         "4.2",
		check:       checkLatestTag,
	})
	register(&Rule{
		ID: "DH202", Name: "no-digest-pin", Category: "supply-chain", Severity: Info,
		Title: "Base image not pinned by digest",
		Description: "Tags are mutable. Pinning image@sha256:... guarantees you build on exactly the " +
			"bytes you reviewed. Pair it with Renovate or Dependabot so the pin keeps moving.",
		Remediation: "Use FROM image:tag@sha256:<digest> (docker buildx imagetools inspect image:tag prints it).",
		CIS:         "4.2",
		check:       checkDigest,
	})
	register(&Rule{
		ID: "DH203", Name: "add-remote-url", Category: "supply-chain", Severity: High,
		Title: "ADD fetches a URL without a checksum",
		Description: "ADD <url> downloads whatever the server returns at build time. Nothing verifies it, " +
			"so a compromised or hijacked host ships straight into your image.",
		Remediation: "Use ADD --checksum=sha256:<hash> <url>, or download with curl and verify with sha256sum -c.",
		CIS:         "4.9",
		check:       checkAddURL,
	})
	register(&Rule{
		ID: "DH204", Name: "pipe-to-shell", Category: "supply-chain", Severity: High,
		Title: "Remote script piped into a shell",
		Description: "curl ... | sh runs code you have never seen, with whatever privileges the build has. " +
			"A partial download can even execute half a script.",
		Remediation: "Download to a file, verify its checksum or signature, then run it.",
		CIS:         "4.11",
		check:       checkPipeToShell,
	})
	register(&Rule{
		ID: "DH205", Name: "insecure-transport", Category: "supply-chain", Severity: High,
		Title: "TLS or signature verification disabled",
		Description: "Flags like curl -k, wget --no-check-certificate, pip --trusted-host, apt " +
			"--allow-unauthenticated or [trusted=yes] switch off the checks that stop a man-in-the-middle " +
			"from swapping packages during the build.",
		Remediation: "Remove the flag and fix the root cause (install CA certificates, import the repository key).",
		CIS:         "4.11",
		check:       checkInsecureTransport,
	})
}

func externalStages(f *dockerfile.File) []*dockerfile.Stage {
	var out []*dockerfile.Stage
	for _, s := range f.Stages {
		if s.Parent < 0 && !s.IsScratch() && !dockerfile.IsDynamic(s.Image) {
			out = append(out, s)
		}
	}
	return out
}

func checkLatestTag(c *checkCtx) {
	for _, s := range externalStages(c.f) {
		ref := dockerfile.ParseImage(s.Image)
		switch {
		case ref.Digest != "":
		case ref.Tag == "":
			c.report(s.From, fmt.Sprintf("base image %q has no tag and floats on :latest", s.Image), nil)
		case ref.Tag == "latest":
			c.report(s.From, fmt.Sprintf("base image %q uses the :latest tag", s.Image), nil)
		}
	}
}

func checkDigest(c *checkCtx) {
	for _, s := range externalStages(c.f) {
		if dockerfile.ParseImage(s.Image).Digest == "" {
			c.report(s.From, fmt.Sprintf("base image %q is not pinned by digest", s.Image), nil)
		}
	}
}

func isURL(s string) bool {
	l := strings.ToLower(s)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// copySources returns the source arguments of COPY/ADD (all but the last).
func copySources(in *dockerfile.Instruction) []string {
	args := in.JSON
	if !in.IsJSON {
		args = in.Words()
	}
	if len(args) < 2 {
		return nil
	}
	return args[:len(args)-1]
}

func checkAddURL(c *checkCtx) {
	for _, in := range c.all("ADD") {
		if _, ok := in.Flag("checksum"); ok {
			continue
		}
		for _, src := range copySources(in) {
			if isURL(src) {
				c.report(in, fmt.Sprintf("ADD downloads %s without --checksum", src), nil)
				break
			}
		}
	}
}

var (
	fetchers     = set("curl", "wget")
	interpreters = set("sh", "bash", "ash", "dash", "zsh", "ksh", "python", "python3", "perl", "ruby", "node", "php")
	substRe      = regexp.MustCompile(`(?:\b(?:ba|z|da|k|a)?sh\s+(?:-\w+\s+)*["']?\$\(\s*(?:curl|wget)\b)|<\(\s*(?:curl|wget)\b`)
)

func checkPipeToShell(c *checkCtx) {
	for _, in := range c.runs(false) {
		script := in.Script()
		if substRe.MatchString(script) {
			c.report(in, "executes a remotely downloaded script without verifying it", nil)
			continue
		}
	pipes:
		for _, p := range ParseShell(script) {
			fetch := ""
			for _, cmd := range p {
				if fetchers[cmd.Name] {
					fetch = cmd.Name
				} else if fetch != "" && interpreters[cmd.Name] {
					c.report(in, fmt.Sprintf("pipes %s output straight into %s", fetch, cmd.Name), nil)
					break pipes
				}
			}
		}
	}
}

var (
	shortFlagCluster = regexp.MustCompile(`^-[a-zA-Z]+$`)
	insecureText     = []struct {
		re  *regexp.Regexp
		why string
	}{
		{regexp.MustCompile(`\[[^\]]*trusted=yes[^\]]*\]`), "apt source marked [trusted=yes] skips signature checks"},
		{regexp.MustCompile(`(?i)strict-ssl\s*(=\s*|\s+)false`), "npm/yarn strict-ssl disabled"},
		{regexp.MustCompile(`(?i)http\.sslverify\s*(=\s*|\s+)false|GIT_SSL_NO_VERIFY`), "git TLS verification disabled"},
		{regexp.MustCompile(`Acquire::https::Verify-(Peer|Host)\s*=?\s*"?false`), "apt TLS verification disabled"},
	}
	insecureEnv = map[string]string{
		"NODE_TLS_REJECT_UNAUTHORIZED": "0",
		"PYTHONHTTPSVERIFY":            "0",
		"GIT_SSL_NO_VERIFY":            "",
		"CURL_INSECURE":                "",
	}
)

func plainHTTP(arg string) bool {
	l := strings.ToLower(arg)
	if !strings.HasPrefix(l, "http://") {
		return false
	}
	host := strings.TrimPrefix(l, "http://")
	return !strings.HasPrefix(host, "localhost") && !strings.HasPrefix(host, "127.0.0.1")
}

func insecureReasons(cmd Command) []string {
	var why []string
	switch cmd.Name {
	case "curl":
		for _, a := range cmd.Args {
			if a == "--insecure" || (shortFlagCluster.MatchString(a) && strings.Contains(a, "k")) {
				why = append(why, "curl -k/--insecure disables TLS verification")
				break
			}
		}
	case "wget":
		if cmd.Has("--no-check-certificate") {
			why = append(why, "wget --no-check-certificate disables TLS verification")
		}
	case "apt", "apt-get":
		if cmd.Has("--allow-unauthenticated", "--allow-insecure-repositories") {
			why = append(why, "apt installs unauthenticated packages")
		}
	case "yum", "dnf", "microdnf", "zypper":
		if cmd.Has("--nogpgcheck", "--no-gpg-checks") {
			why = append(why, cmd.Name+" skips GPG signature checks")
		}
	case "rpm":
		if cmd.Has("--nosignature", "--nodigest") {
			why = append(why, "rpm skips signature checks")
		}
	case "apk":
		if cmd.Has("--allow-untrusted") {
			why = append(why, "apk --allow-untrusted installs unsigned packages")
		}
	}
	if strings.HasPrefix(cmd.Name, "pip") && cmd.Has("--trusted-host") {
		why = append(why, "pip --trusted-host disables TLS verification")
	}
	if fetchers[cmd.Name] {
		for _, a := range cmd.Args {
			if plainHTTP(a) {
				why = append(why, cmd.Name+" downloads over plain HTTP ("+a+")")
				break
			}
		}
	}
	return why
}

func checkInsecureTransport(c *checkCtx) {
	for _, in := range c.runs(false) {
		script := in.Script()
		var why []string
		for _, cmd := range Commands(script) {
			why = append(why, insecureReasons(cmd)...)
		}
		for _, t := range insecureText {
			if t.re.MatchString(script) {
				why = append(why, t.why)
			}
		}
		if len(why) > 0 {
			c.report(in, strings.Join(dedupe(why), "; "), nil)
		}
	}
	for _, in := range c.all("ENV") {
		for _, kv := range dockerfile.KeyValues(in) {
			if want, ok := insecureEnv[strings.ToUpper(kv.Key)]; ok && (want == "" || kv.Value == want) {
				c.report(in, fmt.Sprintf("ENV %s=%s disables TLS verification for every process in the image", kv.Key, kv.Value), nil)
			}
		}
	}
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
