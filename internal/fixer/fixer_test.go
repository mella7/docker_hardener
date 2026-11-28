package fixer

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mella7/docker_hardener/internal/dockerfile"
	"github.com/mella7/docker_hardener/internal/rules"
)

var update = flag.Bool("update", false, "rewrite golden files")

func fix(t *testing.T, path string, src []byte) (Result, []rules.Finding) {
	t.Helper()
	f, err := dockerfile.Parse(path, src)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	findings := rules.Lint(f, rules.Options{})
	return Apply(f, findings, nil), findings
}

func TestGolden(t *testing.T) {
	inputs, _ := filepath.Glob("testdata/*.Dockerfile")
	if len(inputs) == 0 {
		t.Fatal("no testdata")
	}
	for _, in := range inputs {
		t.Run(filepath.Base(in), func(t *testing.T) {
			src, err := os.ReadFile(in)
			if err != nil {
				t.Fatal(err)
			}
			res, before := fix(t, in, src)
			golden := strings.TrimSuffix(in, ".Dockerfile") + ".golden"
			if *update {
				if err := os.WriteFile(golden, res.Fixed, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("missing golden file (run go test ./internal/fixer -update): %v", err)
			}
			if string(res.Fixed) != string(want) {
				t.Errorf("fixed output differs from %s:\n%s", golden, res.Fixed)
			}

			// The fixed file must parse, must not regress, and fixing it
			// again must be a no-op.
			again, after := fix(t, in, res.Fixed)
			if again.Changed() {
				t.Errorf("fix is not idempotent, second pass changed:\n%s", again.Fixed)
			}
			for _, fd := range after {
				if fd.Fixable {
					t.Errorf("still fixable after fix: %s %s", fd.RuleID, fd.Message)
				}
			}
			if s1, _ := rules.Score(before); len(res.Applied) > 0 {
				if s2, _ := rules.Score(after); s2 <= s1 {
					t.Errorf("score did not improve: %d -> %d", s1, s2)
				}
			}
		})
	}
}

func TestOnly(t *testing.T) {
	src := []byte("FROM debian:12\nADD a /a\nRUN apt-get install -y curl\n")
	f, _ := dockerfile.Parse("Dockerfile", src)
	res := Apply(f, rules.Lint(f, rules.Options{}), map[string]bool{"DH401": true})
	want := "FROM debian:12\nCOPY a /a\nRUN apt-get install -y curl\n"
	if string(res.Fixed) != want {
		t.Errorf("got:\n%s", res.Fixed)
	}
}

func TestBacktickEscape(t *testing.T) {
	src := []byte("# escape=`\nFROM debian:12\nRUN apt-get update `\n  && apt-get install -y curl\n")
	f, _ := dockerfile.Parse("Dockerfile", src)
	res := Apply(f, rules.Lint(f, rules.Options{}), map[string]bool{"DH403": true})
	if !strings.Contains(string(res.Fixed), "curl `\n  && rm -rf /var/lib/apt/lists/*") {
		t.Errorf("escape char not respected:\n%s", res.Fixed)
	}
}

func TestNoTrailingNewline(t *testing.T) {
	src := []byte("FROM debian:12\nADD a /a")
	f, _ := dockerfile.Parse("Dockerfile", src)
	res := Apply(f, rules.Lint(f, rules.Options{}), map[string]bool{"DH401": true})
	if string(res.Fixed) != "FROM debian:12\nCOPY a /a" {
		t.Errorf("got %q", res.Fixed)
	}
}
