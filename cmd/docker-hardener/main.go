// Command docker-hardener lints Dockerfiles for security problems, fixes the
// ones it safely can, and summarises Trivy image scans.
package main

import (
	"os"

	"github.com/mella7/docker_hardener/internal/cli"
)

// Set with -ldflags "-X main.version=... -X main.commit=... -X main.date=...".
var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

func main() {
	app := &cli.App{
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		Build:  cli.BuildInfo{Version: version, Commit: commit, Date: date},
		Getenv: os.Getenv,
	}
	os.Exit(app.Run(os.Args[1:]))
}
