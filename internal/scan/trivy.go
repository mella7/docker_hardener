// Package scan runs Trivy against a built image and summarises the result.
package scan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strings"
)

// Vulnerability is one CVE in one package.
type Vulnerability struct {
	ID        string `json:"id"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
	Severity  string `json:"severity"`
	Title     string `json:"title,omitempty"`
	Target    string `json:"target"`
}

// Report is the summarised scan of one image.
type Report struct {
	Image           string          `json:"image"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	Counts          map[string]int  `json:"counts"`
	Fixable         int             `json:"fixable"`
}

// SeverityOrder ranks Trivy severities, higher is worse.
var SeverityOrder = map[string]int{"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

// ErrTrivyMissing is returned when the trivy binary cannot be found.
var ErrTrivyMissing = errors.New("trivy not found in PATH; install it from https://trivy.dev or pass --trivy /path/to/trivy")

// Options for a scan.
type Options struct {
	Trivy         string // binary, default "trivy"
	IgnoreUnfixed bool
	Severities    string // passed to --severity, e.g. "HIGH,CRITICAL"
}

// Run scans an image with Trivy.
func Run(ctx context.Context, image string, opts Options) (*Report, error) {
	bin := opts.Trivy
	if bin == "" {
		bin = "trivy"
	}
	path, err := exec.LookPath(bin)
	if err != nil {
		return nil, ErrTrivyMissing
	}
	args := []string{"image", "--format", "json", "--quiet", "--scanners", "vuln"}
	if opts.IgnoreUnfixed {
		args = append(args, "--ignore-unfixed")
	}
	if opts.Severities != "" {
		args = append(args, "--severity", opts.Severities)
	}
	args = append(args, "--", image)

	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("trivy failed: %s", msg)
	}
	rep, err := Parse(&stdout)
	if err != nil {
		return nil, err
	}
	if rep.Image == "" {
		rep.Image = image
	}
	return rep, nil
}

type trivyOutput struct {
	ArtifactName string `json:"ArtifactName"`
	Results      []struct {
		Target          string `json:"Target"`
		Vulnerabilities []struct {
			VulnerabilityID  string `json:"VulnerabilityID"`
			PkgName          string `json:"PkgName"`
			InstalledVersion string `json:"InstalledVersion"`
			FixedVersion     string `json:"FixedVersion"`
			Severity         string `json:"Severity"`
			Title            string `json:"Title"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// Parse reads Trivy's JSON output. The result is sorted worst first, with
// vulnerabilities that have a fix ahead of those that do not.
func Parse(r io.Reader) (*Report, error) {
	var out trivyOutput
	if err := json.NewDecoder(r).Decode(&out); err != nil {
		return nil, fmt.Errorf("parse trivy output: %w", err)
	}
	rep := &Report{Image: out.ArtifactName, Counts: map[string]int{}, Vulnerabilities: []Vulnerability{}}
	seen := map[string]bool{}
	for _, res := range out.Results {
		for _, v := range res.Vulnerabilities {
			key := v.VulnerabilityID + "|" + v.PkgName + "|" + v.InstalledVersion
			if seen[key] {
				continue
			}
			seen[key] = true
			sev := strings.ToUpper(v.Severity)
			rep.Vulnerabilities = append(rep.Vulnerabilities, Vulnerability{
				ID: v.VulnerabilityID, Package: v.PkgName, Installed: v.InstalledVersion,
				Fixed: v.FixedVersion, Severity: sev, Title: v.Title, Target: res.Target,
			})
			rep.Counts[sev]++
			if v.FixedVersion != "" {
				rep.Fixable++
			}
		}
	}
	sort.SliceStable(rep.Vulnerabilities, func(i, j int) bool {
		a, b := rep.Vulnerabilities[i], rep.Vulnerabilities[j]
		if SeverityOrder[a.Severity] != SeverityOrder[b.Severity] {
			return SeverityOrder[a.Severity] > SeverityOrder[b.Severity]
		}
		if (a.Fixed != "") != (b.Fixed != "") {
			return a.Fixed != ""
		}
		return a.ID < b.ID
	})
	return rep, nil
}

// AtLeast counts vulnerabilities at or above a severity.
func (r *Report) AtLeast(severity string) int {
	min := SeverityOrder[strings.ToUpper(severity)]
	n := 0
	for sev, c := range r.Counts {
		if SeverityOrder[sev] >= min {
			n += c
		}
	}
	return n
}
