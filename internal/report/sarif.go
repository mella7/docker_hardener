package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/mella7/docker_hardener/internal/rules"
)

const rulesDocURL = "https://github.com/mella7/docker_hardener/blob/main/docs/RULES.md#"

// Minimal SARIF 2.1.0 model, enough for GitHub code scanning.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	ShortDescription sarifText       `json:"shortDescription"`
	FullDescription  sarifText       `json:"fullDescription"`
	Help             sarifHelp       `json:"help"`
	HelpURI          string          `json:"helpUri"`
	DefaultConfig    sarifConfig     `json:"defaultConfiguration"`
	Properties       sarifProperties `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifHelp struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifProperties struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
	Precision        string   `json:"precision"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	RuleIndex int             `json:"ruleIndex"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
	EndLine   int `json:"endLine"`
}

func sarifLevel(s rules.Severity) string {
	switch s {
	case rules.Critical, rules.High:
		return "error"
	case rules.Medium:
		return "warning"
	}
	return "note"
}

// GitHub sorts code scanning alerts by this 0-10 score.
var securitySeverity = map[rules.Severity]string{
	rules.Critical: "9.5", rules.High: "8.0", rules.Medium: "5.5", rules.Low: "3.0", rules.Info: "1.0",
}

// SARIF writes a SARIF 2.1.0 log for GitHub code scanning and other tools.
func SARIF(w io.Writer, results []FileResult, version string) error {
	all := rules.All()
	index := map[string]int{}
	var srules []sarifRule
	for i, r := range all {
		index[r.ID] = i
		help := r.Description + "\n\nFix: " + r.Remediation
		md := fmt.Sprintf("%s\n\n**Fix:** %s", r.Description, r.Remediation)
		tags := []string{"security", "dockerfile", r.Category}
		if r.CIS != "" {
			md += fmt.Sprintf("\n\nCIS Docker Benchmark %s", r.CIS)
			tags = append(tags, "cis-docker-"+r.CIS)
		}
		srules = append(srules, sarifRule{
			ID:               r.ID,
			Name:             r.Name,
			ShortDescription: sarifText{r.Title},
			FullDescription:  sarifText{r.Description},
			Help:             sarifHelp{Text: help, Markdown: md},
			HelpURI:          rulesDocURL + strings.ToLower(r.ID),
			DefaultConfig:    sarifConfig{sarifLevel(r.Severity)},
			Properties: sarifProperties{
				Tags:             tags,
				SecuritySeverity: securitySeverity[r.Severity],
				Precision:        "high",
			},
		})
	}

	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name:           "docker-hardener",
			Version:        version,
			InformationURI: "https://github.com/mella7/docker_hardener",
			Rules:          srules,
		}},
		Results: []sarifResult{},
	}
	for _, fr := range results {
		for _, f := range fr.Findings {
			run.Results = append(run.Results, sarifResult{
				RuleID:    f.RuleID,
				RuleIndex: index[f.RuleID],
				Level:     sarifLevel(f.Severity),
				Message:   sarifText{f.Message},
				Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: filepath.ToSlash(filepath.Clean(fr.Path))},
					Region:           sarifRegion{StartLine: f.Line, EndLine: f.EndLine},
				}}},
			})
		}
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	})
}

// GitHub writes workflow commands that show up as annotations on the PR diff.
func GitHub(w io.Writer, results []FileResult) error {
	for _, fr := range results {
		if fr.Error != "" {
			fmt.Fprintf(w, "::error file=%s::%s\n", ghProp(fr.Path), ghMsg(fr.Error))
			continue
		}
		for _, f := range fr.Findings {
			level := "warning"
			switch f.Severity {
			case rules.Critical, rules.High:
				level = "error"
			case rules.Low, rules.Info:
				level = "notice"
			}
			fmt.Fprintf(w, "::%s file=%s,line=%d,endLine=%d,title=%s::%s\n",
				level, ghProp(filepath.ToSlash(fr.Path)), f.Line, f.EndLine,
				ghProp(f.RuleID+" "+f.Name), ghMsg(f.Message))
		}
		fmt.Fprintf(w, "::notice file=%s,title=docker-hardener::Hardening score %d/100 (%s)\n",
			ghProp(filepath.ToSlash(fr.Path)), fr.Score, fr.Grade)
	}
	return nil
}

var (
	ghMsgEscaper  = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	ghPropEscaper = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
)

func ghMsg(s string) string  { return ghMsgEscaper.Replace(s) }
func ghProp(s string) string { return ghPropEscaper.Replace(s) }
