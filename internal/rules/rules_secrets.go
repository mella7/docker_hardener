package rules

import (
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
)

func init() {
	register(&Rule{
		ID: "DH301", Name: "secret-in-env", Category: "secrets", Severity: Critical,
		Title: "Secret stored in ENV",
		Description: "ENV values are written into the image config. Anyone who can pull the image reads " +
			"them with docker inspect, and they stay in every container started from it.",
		Remediation: "Pass secrets at runtime (orchestrator secrets, mounted files) and use " +
			"RUN --mount=type=secret for build-time secrets.",
		CIS:   "4.10",
		check: checkSecretEnv,
	})
	register(&Rule{
		ID: "DH302", Name: "sensitive-file", Category: "secrets", Severity: High,
		Title: "Credential or key file copied into the image",
		Description: "Files such as .env, id_rsa, *.pem, .npmrc or cloud credentials end up in an image " +
			"layer. Deleting them in a later step does not help: the earlier layer still has them.",
		Remediation: "Keep these files out of the build context (.dockerignore) and use " +
			"RUN --mount=type=secret,id=... when a build step needs them.",
		CIS:   "4.10",
		check: checkSensitiveFiles,
	})
	register(&Rule{
		ID: "DH303", Name: "hardcoded-credential", Category: "secrets", Severity: Critical,
		Title: "Hard-coded credential",
		Description: "The Dockerfile contains something that looks like a real credential (cloud access " +
			"key, GitHub/GitLab/Slack token, private key, password in a URL). It is now in your git " +
			"history and in the image.",
		Remediation: "Revoke and rotate the credential first, then move it to a build secret.",
		CIS:         "4.10",
		check:       checkHardcodedCredentials,
	})
	register(&Rule{
		ID: "DH304", Name: "no-dockerignore", Category: "secrets", Severity: Medium,
		Title: "Whole build context copied without .dockerignore",
		Description: "COPY . copies everything in the build context. Without a .dockerignore that " +
			"includes .git, local .env files, SSH keys and editor junk.",
		Remediation: "Add a .dockerignore (start with .git, .env*, *.pem, *.key, node_modules, " +
			"__pycache__) or copy only what the image needs.",
		check: checkDockerignore,
	})
	register(&Rule{
		ID: "DH305", Name: "secret-build-arg", Category: "secrets", Severity: High,
		Title: "Secret passed as a build argument",
		Description: "Build arguments are not secret: their values show up in docker history and in " +
			"the provenance attached to the image.",
		Remediation: "Use RUN --mount=type=secret,id=token and docker build --secret id=token,env=TOKEN.",
		CIS:         "4.10",
		check:       checkSecretArg,
	})
}

var (
	secretNameRe = regexp.MustCompile(`(?i)(passw(or)?d|passwd|secret|token|api_?key|access_?key|private_?key|credentials?|auth_?key|(^|_)pat$)`)
	notSecretRe  = regexp.MustCompile(`(?i)(_file|_path|_dir|_url|_uri|_host|_endpoint|_name|_id|_enabled|_type|_timeout|_ttl|_length|_header|_user|_username)$`)
	onlyVarRe    = regexp.MustCompile(`^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$`)
)

func isSecretName(k string) bool {
	return secretNameRe.MatchString(k) && !notSecretRe.MatchString(k)
}

func checkSecretEnv(c *checkCtx) {
	for _, in := range c.all("ENV") {
		for _, kv := range dockerfile.KeyValues(in) {
			if !isSecretName(kv.Key) || kv.Value == "" {
				continue
			}
			if onlyVarRe.MatchString(kv.Value) {
				c.report(in, fmt.Sprintf("ENV %s copies the build arg %s into the image config", kv.Key, kv.Value), nil)
			} else {
				c.report(in, fmt.Sprintf("ENV %s holds a literal secret value", kv.Key), nil)
			}
		}
	}
}

func checkSecretArg(c *checkCtx) {
	for _, in := range c.all("ARG") {
		for _, kv := range dockerfile.KeyValues(in) {
			if !isSecretName(kv.Key) {
				continue
			}
			msg := fmt.Sprintf("ARG %s: build args are visible in image history", kv.Key)
			if kv.Value != "" {
				msg += " and this one has a default value committed to the repo"
			}
			c.report(in, msg, nil)
		}
	}
}

var (
	sensitiveNames = set(".env", ".netrc", ".npmrc", ".pypirc", ".git-credentials", ".htpasswd",
		"credentials", "credentials.json", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
		"kubeconfig", "secrets.yaml", "secrets.yml", "terraform.tfstate", ".vault-token")
	sensitiveDirs = set(".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".gcloud")
	sensitiveExt  = set(".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ppk", ".tfvars")
	harmlessEnv   = regexp.MustCompile(`(?i)\.env\.(example|sample|template|dist|defaults)$`)
)

func sensitivePath(p string) bool {
	p = strings.TrimSuffix(strings.ToLower(p), "/")
	base := path.Base(p)
	switch {
	case harmlessEnv.MatchString(base), strings.HasSuffix(base, ".pub"):
		return false
	case sensitiveNames[base], sensitiveDirs[base], sensitiveExt[path.Ext(base)],
		strings.HasPrefix(base, ".env."), strings.HasPrefix(base, "id_rsa"):
		return true
	}
	for _, part := range strings.Split(p, "/") {
		if sensitiveDirs[part] {
			return true
		}
	}
	return false
}

func checkSensitiveFiles(c *checkCtx) {
	for _, in := range c.all("COPY", "ADD") {
		for _, src := range copySources(in) {
			if !isURL(src) && sensitivePath(src) {
				c.report(in, fmt.Sprintf("copies %s into the image", src), nil)
				break
			}
		}
	}
}

var credentialPatterns = []struct {
	re   *regexp.Regexp
	kind string
}{
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), "AWS access key"},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`), "GitHub token"},
	{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`), "GitHub token"},
	{regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`), "GitLab token"},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`), "Slack token"},
	{regexp.MustCompile(`\bsk_live_[0-9a-zA-Z]{24,}\b`), "Stripe secret key"},
	{regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`), "Google API key"},
	{regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), "npm token"},
	{regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`), "private key"},
	{regexp.MustCompile(`\b[a-z][a-z0-9+.-]*://[^/\s:@$]+:[^/\s@$]{3,}@`), "password in URL"},
}

func redact(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "****"
}

func checkHardcodedCredentials(c *checkCtx) {
	for _, in := range c.f.Instructions {
		if in.Cmd == "ENV" || in.Cmd == "ARG" {
			covered := false
			for _, kv := range dockerfile.KeyValues(in) {
				covered = covered || isSecretName(kv.Key)
			}
			if covered {
				continue // DH301/DH305 already report these
			}
		}
		for _, p := range credentialPatterns {
			if m := p.re.FindString(in.Original); m != "" {
				shown := redact(m)
				if p.kind == "password in URL" {
					// keep scheme, user and host so it can be found: https://deploy:****@
					user := m[:strings.LastIndex(m[:len(m)-1], ":")+1]
					shown = user + "****@"
				}
				c.report(in, fmt.Sprintf("hard-coded %s (%s)", p.kind, shown), nil)
				break
			}
		}
	}
}

func checkDockerignore(c *checkCtx) {
	dir := c.opts.ContextDir
	if dir == "" {
		return
	}
	if fileExists(filepath.Join(dir, ".dockerignore")) ||
		fileExists(c.f.Path+".dockerignore") {
		return
	}
	for _, in := range c.all("COPY", "ADD") {
		if _, ok := in.Flag("from"); ok {
			continue
		}
		for _, src := range copySources(in) {
			switch strings.TrimSuffix(src, "/") {
			case ".", "./*", "*":
				c.report(in, "copies the whole build context and there is no .dockerignore", nil)
				return
			}
		}
	}
}
