package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mella7/docker_hardener/internal/dockerfile"
	"github.com/mella7/docker_hardener/internal/rules"
)

func sample(t *testing.T) []FileResult {
	t.Helper()
	src := "FROM ubuntu:24.04\nRUN chmod 777 /app\nENV API_TOKEN=abc123\nCMD bash\n"
	f, err := dockerfile.Parse("./svc/Dockerfile", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	fs := rules.Lint(f, rules.Options{})
	score, grade := rules.Score(fs)
	return []FileResult{
		{Path: f.Path, Findings: fs, Score: score, Grade: grade, Source: f},
		{Path: "broken/Dockerfile", Error: "no FROM instruction found"},
	}
}

func TestText(t *testing.T) {
	var plain, color bytes.Buffer
	if err := Text(&plain, sample(t), false); err != nil {
		t.Fatal(err)
	}
	out := plain.String()
	for _, want := range []string{"./svc/Dockerfile", "2 | RUN chmod 777 /app", "DH103", "Hardening score:", "error: no FROM"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "\033[") {
		t.Error("colour codes with colour off")
	}
	_ = Text(&color, sample(t), true)
	if !strings.Contains(color.String(), "\033[") {
		t.Error("no colour codes with colour on")
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, "json", sample(t), false, "v1"); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Results []struct {
			File     string `json:"file"`
			Score    int    `json:"score"`
			Error    string `json:"error"`
			Findings []struct {
				Rule     string `json:"rule"`
				Severity string `json:"severity"`
				Line     int    `json:"line"`
			} `json:"findings"`
		} `json:"results"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Results) != 2 || len(doc.Results[0].Findings) == 0 || doc.Results[1].Error == "" {
		t.Fatalf("unexpected JSON: %s", buf.String())
	}
	if doc.Results[1].Findings == nil {
		t.Error("findings should be [] not null for files with an error")
	}
	if f := doc.Results[0].Findings[0]; f.Severity == "" || f.Line == 0 {
		t.Errorf("finding fields missing: %+v", f)
	}
}

func TestSARIFRules(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, sample(t), "v1"); err != nil {
		t.Fatal(err)
	}
	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string            `json:"id"`
						HelpURI    string            `json:"helpUri"`
						Properties map[string]any    `json:"properties"`
						Default    map[string]string `json:"defaultConfiguration"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	driver := log.Runs[0].Tool.Driver
	if len(driver.Rules) != len(rules.All()) {
		t.Errorf("SARIF lists %d rules, engine has %d", len(driver.Rules), len(rules.All()))
	}
	for _, r := range driver.Rules {
		if r.Properties["security-severity"] == nil || r.Default["level"] == "" || !strings.HasSuffix(r.HelpURI, strings.ToLower(r.ID)) {
			t.Errorf("rule %s metadata incomplete: %+v", r.ID, r)
		}
	}
	if uri := log.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI; uri != "svc/Dockerfile" {
		t.Errorf("uri = %q, want a clean relative path", uri)
	}
}

func TestGitHubEscaping(t *testing.T) {
	var buf bytes.Buffer
	_ = GitHub(&buf, []FileResult{{
		Path:  "a,b:c/Dockerfile",
		Score: 50, Grade: "F",
		Findings: []rules.Finding{{RuleID: "DH101", Name: "root-user", Severity: rules.High,
			Message: "100% bad\nsecond line", Line: 3, EndLine: 3}},
	}})
	out := buf.String()
	if !strings.Contains(out, "file=a%2Cb%3Ac/Dockerfile") || !strings.Contains(out, "::100%25 bad%0Asecond line") {
		t.Errorf("escaping wrong:\n%s", out)
	}
}

func TestMarkdown(t *testing.T) {
	results := append(sample(t), FileResult{
		Path: "pipe/Dockerfile", Score: 80, Grade: "B",
		Findings: []rules.Finding{{RuleID: "DH204", Name: "pipe-to-shell", Severity: rules.High,
			Message: "pipes curl | sh", Line: 2}},
	})
	var buf bytes.Buffer
	if err := Write(&buf, "markdown", results, false, "v1"); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"## docker-hardener", "| Severity | Rule |", "**Error:**", `pipes curl \| sh`} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown lacks %q:\n%s", want, out)
		}
	}
	critical := strings.Index(out, "| critical |")
	low := strings.Index(out, "| low |")
	if critical < 0 || low < 0 || critical > low {
		t.Errorf("rows should be sorted worst first:\n%s", out)
	}
}

func TestUnknownFormat(t *testing.T) {
	if err := Write(&bytes.Buffer{}, "xml", nil, false, ""); err == nil {
		t.Error("expected an error for an unknown format")
	}
}
