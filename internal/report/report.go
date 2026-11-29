// Package report renders lint results as text, JSON, SARIF or GitHub
// workflow annotations.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
	"github.com/mella7/docker_hardener/internal/rules"
)

// FileResult is the outcome of linting one Dockerfile.
type FileResult struct {
	Path     string          `json:"file"`
	Score    int             `json:"score"`
	Grade    string          `json:"grade"`
	Findings []rules.Finding `json:"findings"`
	Error    string          `json:"error,omitempty"`

	Source *dockerfile.File `json:"-"`
}

// Formats lists the supported output formats.
var Formats = []string{"text", "json", "sarif", "github", "markdown"}

// Write renders results in the given format.
func Write(w io.Writer, format string, results []FileResult, color bool, version string) error {
	switch format {
	case "text", "":
		return Text(w, results, color)
	case "json":
		return JSON(w, results)
	case "sarif":
		return SARIF(w, results, version)
	case "github":
		return GitHub(w, results)
	case "markdown", "md":
		return Markdown(w, results)
	}
	return fmt.Errorf("unknown format %q (use %s)", format, strings.Join(Formats, ", "))
}

// JSON writes machine-readable results.
func JSON(w io.Writer, results []FileResult) error {
	for i := range results {
		if results[i].Findings == nil {
			results[i].Findings = []rules.Finding{}
		}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Results []FileResult `json:"results"`
	}{results})
}
