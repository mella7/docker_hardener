package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	app := &App{
		Stdout: &out, Stderr: &errb,
		Build:  BuildInfo{Version: "test", Commit: "abc", Date: "today"},
		Getenv: func(string) string { return "" },
	}
	code := app.Run(args)
	return code, out.String(), errb.String()
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const bad = "FROM debian:12\nADD app /app\nRUN apt-get update && apt-get install -y curl\n"
const good = "FROM gcr.io/distroless/static-debian12:nonroot\nCOPY app /app\nHEALTHCHECK CMD [\"/app\", \"health\"]\n"

func TestLintExitCodes(t *testing.T) {
	dir := t.TempDir()
	b := writeFile(t, dir, "bad/Dockerfile", bad)
	g := writeFile(t, dir, "good/Dockerfile", good)

	if code, _, _ := run(t, "lint", b); code != ExitFindings {
		t.Errorf("bad file: exit %d, want %d", code, ExitFindings)
	}
	if code, _, _ := run(t, "lint", g); code != ExitOK {
		t.Errorf("good file: exit %d", code)
	}
	if code, _, _ := run(t, "lint", b, "--fail-on", "none"); code != ExitOK {
		t.Errorf("--fail-on none: exit %d", code)
	}
	if code, _, _ := run(t, "lint", b, "--fail-on", "none", "--min-score", "99"); code != ExitFindings {
		t.Errorf("--min-score: exit %d", code)
	}
	if code, _, _ := run(t, "lint", filepath.Join(dir, "missing")); code != ExitError {
		t.Errorf("missing file: exit %d", code)
	}
	if code, _, _ := run(t, "lint", b, "--fail-on", "bogus"); code != ExitError {
		t.Errorf("bad severity: exit %d", code)
	}
}

func TestLintDirectory(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "Dockerfile", good)
	writeFile(t, dir, "svc/api.Dockerfile", good)
	writeFile(t, dir, "svc/Dockerfile.dev", good)
	writeFile(t, dir, "node_modules/x/Dockerfile", bad)
	writeFile(t, dir, "Dockerfile.dockerignore", ".git\n")
	_, out, _ := run(t, "lint", dir, "-f", "json")
	var res struct {
		Results []struct{ File string } `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("json: %v\n%s", err, out)
	}
	if len(res.Results) != 3 {
		t.Errorf("want 3 Dockerfiles, got %+v", res.Results)
	}
}

func TestSARIF(t *testing.T) {
	dir := t.TempDir()
	b := writeFile(t, dir, "Dockerfile", bad)
	out := filepath.Join(dir, "out.sarif")
	run(t, "lint", b, "--format", "sarif", "-o", out)
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct{ ID string } `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || len(log.Runs) != 1 || len(log.Runs[0].Results) == 0 {
		t.Fatalf("unexpected SARIF: %s", data)
	}
	r := log.Runs[0]
	for _, res := range r.Results {
		if r.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Errorf("ruleIndex %d does not point at %s", res.RuleIndex, res.RuleID)
		}
	}
}

func TestGitHubAnnotations(t *testing.T) {
	dir := t.TempDir()
	b := writeFile(t, dir, "Dockerfile", bad)
	_, out, _ := run(t, "lint", b, "-f", "github")
	if !strings.Contains(out, "::error file=") || !strings.Contains(out, "title=DH101 root-user::") {
		t.Errorf("annotations missing:\n%s", out)
	}
}

func TestFix(t *testing.T) {
	dir := t.TempDir()
	b := writeFile(t, dir, "Dockerfile", bad)

	code, diffOut, _ := run(t, "fix", b)
	if code != ExitOK || !strings.Contains(diffOut, "+COPY app /app") {
		t.Fatalf("dry run: exit %d\n%s", code, diffOut)
	}
	if data, _ := os.ReadFile(b); string(data) != bad {
		t.Fatal("dry run modified the file")
	}
	if code, _, _ := run(t, "fix", b, "--check"); code != ExitFindings {
		t.Errorf("--check with pending fixes: exit %d", code)
	}

	if code, _, stderr := run(t, "fix", "--write", b); code != ExitOK {
		t.Fatalf("--write: exit %d: %s", code, stderr)
	}
	data, _ := os.ReadFile(b)
	for _, want := range []string{"COPY app /app", "--no-install-recommends", "rm -rf /var/lib/apt/lists/*", "USER app"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("fixed file lacks %q:\n%s", want, data)
		}
	}
	if code, _, _ := run(t, "fix", b, "--check"); code != ExitOK {
		t.Errorf("--check after fixing: exit %d", code)
	}
}

func TestFixOutput(t *testing.T) {
	dir := t.TempDir()
	b := writeFile(t, dir, "Dockerfile", bad)
	o := filepath.Join(dir, "Dockerfile.fixed")
	if code, _, _ := run(t, "fix", b, "-o", o, "--only", "DH401"); code != ExitOK {
		t.Fatal("fix -o failed")
	}
	data, _ := os.ReadFile(o)
	if !strings.Contains(string(data), "COPY app /app") || strings.Contains(string(data), "USER app") {
		t.Errorf("--only not respected:\n%s", data)
	}
}

func TestRulesCommand(t *testing.T) {
	_, out, _ := run(t, "rules")
	if !strings.Contains(out, "DH101") || !strings.Contains(out, "DH502") {
		t.Errorf("rules list:\n%s", out)
	}
	_, out, _ = run(t, "rules", "root-user")
	if !strings.Contains(out, "CIS Docker Benchmark: 4.1") {
		t.Errorf("explain:\n%s", out)
	}
	_, out, _ = run(t, "rules", "--format", "markdown")
	if !strings.HasPrefix(out, "# Rules") || !strings.Contains(out, "### DH303") {
		t.Errorf("markdown:\n%s", out)
	}
	if code, _, _ := run(t, "rules", "DH999"); code != ExitError {
		t.Errorf("unknown rule exit %d", code)
	}
}

func TestScanWithStub(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stub")
	}
	dir := t.TempDir()
	fixture, _ := filepath.Abs("../scan/testdata/trivy.json")
	stub := writeFile(t, dir, "trivy", "#!/bin/sh\ncat "+fixture+"\n")
	if err := os.Chmod(stub, 0o755); err != nil {
		t.Fatal(err)
	}
	code, out, stderr := run(t, "scan", "python:3.9", "--trivy", stub)
	if code != ExitFindings {
		t.Errorf("criticals present, want exit 1, got %d (%s)", code, stderr)
	}
	if !strings.Contains(out, "2 critical") || !strings.Contains(out, "CVE-2024-0003") {
		t.Errorf("scan output:\n%s", out)
	}
	if code, _, _ := run(t, "scan", "python:3.9", "--trivy", stub, "--fail-on", "none"); code != ExitOK {
		t.Errorf("--fail-on none exit %d", code)
	}
	if code, _, _ := run(t, "scan"); code != ExitError {
		t.Errorf("no image exit %d", code)
	}
}

func TestVersionAndUnknown(t *testing.T) {
	if _, out, _ := run(t, "version"); !strings.Contains(out, "docker-hardener test") {
		t.Errorf("version: %s", out)
	}
	if code, _, _ := run(t, "frobnicate"); code != ExitError {
		t.Errorf("unknown command exit %d", code)
	}
	if code, _, _ := run(t, "lint", "-h"); code != ExitOK {
		t.Errorf("-h exit %d", code)
	}
}
