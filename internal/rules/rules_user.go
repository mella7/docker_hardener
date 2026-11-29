package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
)

func init() {
	register(&Rule{
		ID: "DH101", Name: "root-user", Category: "privileges", Severity: High,
		Title: "Container runs as root",
		Description: "The final stage never switches to a non-root USER, or switches back to root. " +
			"A process running as root inside the container is root on the host's kernel too: one " +
			"container escape or a writable host mount and the attacker owns the node.",
		Remediation: "Create an unprivileged user and add USER after the last build step. " +
			"`fix` does this for Debian, Ubuntu, RHEL-family, Alpine, Node, .NET, distroless and scratch images.",
		CIS:     "4.1",
		AutoFix: true,
		check:   checkRootUser,
	})
	register(&Rule{
		ID: "DH102", Name: "sudo", Category: "privileges", Severity: Medium,
		Title: "sudo used or installed",
		Description: "Build steps already run as the current USER, so sudo is never needed during a build. " +
			"Installing sudo into the image gives anyone who lands in the container an easy way back to root.",
		Remediation: "Switch with USER root for the privileged steps and USER <app> afterwards. Do not install sudo.",
		check:       checkSudo,
	})
	register(&Rule{
		ID: "DH103", Name: "world-writable", Category: "privileges", Severity: Medium,
		Title: "World-writable permissions",
		Description: "chmod 777 (or o+w) lets any user in the container modify those files, which turns " +
			"a low-privilege foothold into code execution as whoever runs them.",
		Remediation: "Give ownership to the app user (COPY --chown=app:app) and use 755/644, or 750/640.",
		check:       checkWorldWritable,
	})
	register(&Rule{
		ID: "DH104", Name: "ssh-server", Category: "privileges", Severity: Medium,
		Title: "SSH server installed or exposed",
		Description: "Running sshd in a container means keys or passwords to manage and one more " +
			"network service to attack. Use docker exec / kubectl exec instead.",
		Remediation: "Remove EXPOSE 22 and the SSH server package. openssh-client is fine if a build step needs git over SSH.",
		check:       checkSSH,
	})
}

func isRootUser(u string) bool {
	name, _, _ := strings.Cut(strings.TrimSpace(u), ":")
	return name == "root" || name == "0"
}

// effectiveUser finds the last USER that applies to a stage, following the
// chain of parent stages.
func effectiveUser(f *dockerfile.File, s *dockerfile.Stage) (*dockerfile.Instruction, string) {
	for _, st := range f.Chain(s) {
		for i := len(st.Instructions) - 1; i >= 0; i-- {
			if in := st.Instructions[i]; in.Cmd == "USER" {
				return in, in.Value
			}
		}
	}
	return nil, ""
}

var buildSteps = set("RUN", "COPY", "ADD", "WORKDIR", "USER", "SHELL", "ONBUILD")

func checkRootUser(c *checkCtx) {
	final := c.f.FinalStage()
	userIn, user := effectiveUser(c.f, final)
	if userIn != nil && !isRootUser(user) {
		return
	}
	root := c.f.RootImage(final)
	fam := imageFamily(root)
	if userIn == nil && fam == famNonRootDefault {
		return
	}

	at := final.From
	msg := "final stage runs as root: there is no USER instruction"
	if userIn != nil {
		at = userIn
		msg = fmt.Sprintf("final stage switches to root (USER %s) and never switches back", user)
	}
	if fam == famService {
		name := dockerfile.ParseImage(root).Name()
		msg += fmt.Sprintf("; the official %s image starts as root and drops privileges in its entrypoint, "+
			"consider an unprivileged variant (e.g. nginxinc/nginx-unprivileged) instead", name)
		c.report(at, msg, nil)
		return
	}

	lines := nonRootLines(fam)
	if name := createdUser(c.f, final); name != "" {
		lines = []string{"USER " + name} // the Dockerfile already makes one, just switch to it
	}
	for i, l := range lines {
		if strings.HasSuffix(l, " \\") {
			lines[i] = l[:len(l)-1] + string(c.f.Escape)
		}
	}
	// Insert after the last build step of the final stage so every RUN and
	// COPY that needs root still gets it.
	after := final.From.EndLine
	for _, in := range final.Instructions {
		if buildSteps[in.Cmd] {
			after = in.EndLine
		}
	}
	c.report(at, msg, func(e Editor) {
		if e.Once("DH101") {
			e.InsertAfter(after, append([]string{"", "# docker-hardener: run as an unprivileged user (DH101)"}, lines...)...)
		}
	})
}

var installsRe = regexp.MustCompile(`^(install|add|in)$`)

func checkSudo(c *checkCtx) {
	for _, in := range c.runs(false) {
		for _, cmd := range Commands(in.Script()) {
			if cmd.Sudo {
				c.report(in, "RUN uses sudo; build steps already run as the current USER", nil)
				break
			}
			if isPackageManager(cmd.Name) && installsRe.MatchString(cmd.Sub()) && cmd.Has("sudo") {
				c.report(in, "installs sudo into the image, an easy path back to root", nil)
				break
			}
		}
	}
}

func isPackageManager(name string) bool {
	switch name {
	case "apt", "apt-get", "apk", "yum", "dnf", "microdnf", "zypper":
		return true
	}
	return false
}

var (
	octalWritable    = regexp.MustCompile(`^0?[0-7]?[0-7]{2}[2367]$`)
	symbolicWritable = regexp.MustCompile(`(^|,)[ugo]*[ao][ugo]*[+=][rwxXst]*w`)
)

func checkWorldWritable(c *checkCtx) {
	for _, in := range c.runs(false) {
		for _, cmd := range Commands(in.Script()) {
			if cmd.Name != "chmod" {
				continue
			}
			for _, a := range cmd.Args {
				if octalWritable.MatchString(a) || symbolicWritable.MatchString(a) {
					c.report(in, fmt.Sprintf("chmod %s makes files writable by every user", a), nil)
					break
				}
			}
		}
	}
	for _, in := range c.all("COPY", "ADD") {
		if mode, ok := in.Flag("chmod"); ok && (octalWritable.MatchString(mode) || symbolicWritable.MatchString(mode)) {
			c.report(in, fmt.Sprintf("--chmod=%s makes copied files writable by every user", mode), nil)
		}
	}
}

var sshServers = set("openssh-server", "openssh", "dropbear")

func checkSSH(c *checkCtx) {
	for _, in := range c.all("EXPOSE") {
		for _, w := range in.Words() {
			if port, _, _ := strings.Cut(w, "/"); port == "22" {
				c.report(in, "exposes port 22 (SSH)", nil)
			}
		}
	}
	for _, in := range c.runs(true) {
	cmds:
		for _, cmd := range Commands(in.Script()) {
			if !isPackageManager(cmd.Name) || !installsRe.MatchString(cmd.Sub()) {
				continue
			}
			for _, a := range cmd.Args {
				pkg, _, _ := strings.Cut(a, "=") // apt pins: openssh-server=1:9.2p1-2
				if sshServers[pkg] {
					c.report(in, fmt.Sprintf("installs an SSH server (%s)", a), nil)
					break cmds
				}
			}
		}
	}
}

var (
	userValueFlags = set("-b", "-c", "-d", "-e", "-f", "-g", "-G", "-h", "-k", "-K", "-p", "-P", "-R", "-s", "-u", "-Z",
		"--base-dir", "--comment", "--home-dir", "--home", "--expiredate", "--inactive", "--gid", "--groups",
		"--skel", "--key", "--password", "--root", "--prefix", "--shell", "--uid", "--selinux-user",
		"--ingroup", "--gecos", "--firstuid", "--lastuid", "--firstgid", "--lastgid", "--conf")
	shortCluster = regexp.MustCompile(`^-[a-zA-Z]{2,}$`)
)

// createdUser returns the name of a user created with useradd or adduser in
// the stage or its parents, or "" if there is none.
func createdUser(f *dockerfile.File, s *dockerfile.Stage) string {
	for _, st := range f.Chain(s) {
		for i := len(st.Instructions) - 1; i >= 0; i-- {
			in := st.Instructions[i]
			if in.Cmd != "RUN" {
				continue
			}
			cmds := Commands(in.Script())
			for j := len(cmds) - 1; j >= 0; j-- {
				if name := userFromCommand(cmds[j]); name != "" {
					return name
				}
			}
		}
	}
	return ""
}

func userFromCommand(c Command) string {
	if c.Name != "useradd" && c.Name != "adduser" {
		return ""
	}
	var pos []string
	for i := 0; i < len(c.Args); i++ {
		a := c.Args[i]
		switch {
		case userValueFlags[a]:
			i++ // skip the flag's value
		case shortCluster.MatchString(a):
			if userValueFlags["-"+a[len(a)-1:]] {
				i++ // e.g. -ms /bin/bash: the last letter takes a value
			}
		case strings.HasPrefix(a, "-"):
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) == 0 {
		return ""
	}
	name := pos[len(pos)-1] // useradd [options] NAME
	if c.Name == "adduser" {
		name = pos[0] // Debian: adduser USER [GROUP]
	}
	if strings.ContainsAny(name, "$`") || isRootUser(name) {
		return ""
	}
	return name
}
