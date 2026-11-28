// Package cli implements the docker-hardener command line.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Exit codes.
const (
	ExitOK       = 0
	ExitFindings = 1 // findings above the threshold, or fix --check found changes
	ExitError    = 2 // bad usage, unreadable file, scanner failure
)

// BuildInfo is set by main from linker flags.
type BuildInfo struct {
	Version, Commit, Date string
}

// App holds the process environment so commands are easy to test.
type App struct {
	Stdout, Stderr io.Writer
	Build          BuildInfo
	Getenv         func(string) string
}

const usage = `docker-hardener finds security problems in Dockerfiles and fixes the
ones that can be fixed safely.

Usage:
  docker-hardener <command> [flags] [paths]

Commands:
  lint     Check Dockerfiles and print findings with a hardening score
  fix      Apply automatic fixes (prints a diff unless --write is given)
  scan     Scan a built image for CVEs with Trivy and summarise the result
  rules    List the rules, or explain one: docker-hardener rules DH101
  version  Print version information

Run 'docker-hardener <command> -h' for the flags of a command.

Examples:
  docker-hardener lint                       # ./Dockerfile
  docker-hardener lint . --format sarif -o results.sarif
  docker-hardener fix Dockerfile --write
  docker-hardener scan python:3.12-slim --fail-on critical
`

// Run executes the command line and returns the exit code.
func (a *App) Run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(a.Stderr, usage)
		return ExitError
	}
	cmd, rest := args[0], args[1:]
	var err error
	code := ExitOK
	switch cmd {
	case "lint", "check", "audit":
		code, err = a.lint(rest)
	case "fix", "harden":
		code, err = a.fix(rest)
	case "scan":
		code, err = a.scan(rest)
	case "rules", "explain":
		code, err = a.rules(rest)
	case "version", "--version", "-v":
		fmt.Fprintf(a.Stdout, "docker-hardener %s (commit %s, built %s)\n", a.Build.Version, a.Build.Commit, a.Build.Date)
	case "help", "-h", "--help":
		fmt.Fprint(a.Stdout, usage)
	default:
		fmt.Fprintf(a.Stderr, "unknown command %q\n\n%s", cmd, usage)
		return ExitError
	}
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return ExitOK
		}
		fmt.Fprintf(a.Stderr, "docker-hardener %s: %v\n", cmd, err)
		return ExitError
	}
	return code
}

func (a *App) flagSet(name, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: docker-hardener %s\n\nFlags:\n", synopsis)
		fs.PrintDefaults()
	}
	return fs
}

// parse allows flags before and after positional arguments, so both
// "lint -f json Dockerfile" and "lint Dockerfile -f json" work.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		if rest[0] == "--" {
			return append(pos, rest[1:]...), nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

func (a *App) colorEnabled(noColor bool, w io.Writer) bool {
	if noColor || a.Getenv("NO_COLOR") != "" {
		return false
	}
	if a.Getenv("FORCE_COLOR") != "" {
		return true
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func splitList(s string) map[string]bool {
	out := map[string]bool{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.ToUpper(strings.TrimSpace(p)); p != "" {
			out[p] = true
		}
	}
	return out
}

var dockerfileNames = []string{"Dockerfile", "Containerfile"}

func isDockerfileName(name string) bool {
	lower := strings.ToLower(name)
	for _, n := range dockerfileNames {
		n = strings.ToLower(n)
		if lower == n || strings.HasPrefix(lower, n+".") || strings.HasSuffix(lower, "."+n) {
			return !strings.HasSuffix(lower, ".dockerignore")
		}
	}
	return false
}

var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "testdata": true}

// expandPaths turns directories into the Dockerfiles found inside them.
func expandPaths(paths []string) ([]string, error) {
	if len(paths) == 0 {
		paths = []string{"Dockerfile"}
	}
	var out []string
	for _, p := range paths {
		if p == "-" {
			out = append(out, p)
			continue
		}
		st, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			out = append(out, p)
			continue
		}
		found := 0
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && path != p && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			if !d.IsDir() && isDockerfileName(d.Name()) {
				out = append(out, path)
				found++
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		if found == 0 {
			return nil, fmt.Errorf("no Dockerfile found under %s", p)
		}
	}
	return out, nil
}
