package scan

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestParse(t *testing.T) {
	f, err := os.Open("testdata/trivy.json")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	rep, err := Parse(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Vulnerabilities) != 5 {
		t.Fatalf("want 5 unique vulnerabilities, got %d", len(rep.Vulnerabilities))
	}
	if rep.Counts["CRITICAL"] != 2 || rep.Fixable != 3 {
		t.Errorf("counts = %v fixable = %d", rep.Counts, rep.Fixable)
	}
	// Worst first, and a critical with a fix before a critical without one.
	if first := rep.Vulnerabilities[0]; first.ID != "CVE-2024-0003" {
		t.Errorf("first = %s", first.ID)
	}
	if got := rep.AtLeast("high"); got != 3 {
		t.Errorf("AtLeast(high) = %d", got)
	}
}

func TestRunWithFakeTrivy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stub")
	}
	dir := t.TempDir()
	fixture, _ := filepath.Abs("testdata/trivy.json")
	stub := filepath.Join(dir, "trivy")
	script := "#!/bin/sh\ncat " + fixture + "\n"
	if err := os.WriteFile(stub, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), "python:3.9", Options{Trivy: stub})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Image != "python:3.9" || len(rep.Vulnerabilities) != 5 {
		t.Errorf("unexpected report %+v", rep)
	}
}

func TestMissingTrivy(t *testing.T) {
	_, err := Run(context.Background(), "x", Options{Trivy: "definitely-not-trivy-xyz"})
	if !errors.Is(err, ErrTrivyMissing) {
		t.Errorf("err = %v", err)
	}
}
