package fixer

import (
	"testing"

	"github.com/mella7/docker_hardener/internal/dockerfile"
	"github.com/mella7/docker_hardener/internal/rules"
)

// FuzzLintAndFix feeds arbitrary input through parse, lint and fix. Nothing
// may panic, and whatever the fixer produces must still parse.
func FuzzLintAndFix(f *testing.F) {
	for _, seed := range []string{
		"FROM debian:12\nRUN apt-get update && apt-get install -y curl\n",
		"# escape=`\nFROM alpine\nRUN apk add x `\n  y\n",
		"FROM node AS a\nFROM a\nRUN <<EOF\nnpm i | cat\nEOF\nADD . .\n",
		"ARG B=x\nFROM ${B:-y}\nUSER root\nENV TOKEN=$T\n",
		"FROM scratch\nCOPY [\"a\", \"b\"]\nHEALTHCHECK NONE\n",
		"FROM x\nRUN \\\n",
		"FROM debian:12\nRUN useradd -ms /bin/bash dev\nCMD java -jar app.jar\n",
		"FROM debian:12\nRUN apt-get update && \\\n    apt-get install -y x\nENTRYPOINT ./run.sh\n",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, src string) {
		df, err := dockerfile.Parse("Dockerfile", []byte(src))
		if err != nil {
			return
		}
		findings := rules.Lint(df, rules.Options{})
		rules.Score(findings)
		res := Apply(df, findings, nil)
		if res.Changed() {
			if _, err := dockerfile.Parse("Dockerfile", res.Fixed); err != nil {
				t.Fatalf("fixed output does not parse: %v\ninput:\n%s\noutput:\n%s", err, src, res.Fixed)
			}
		}
	})
}
