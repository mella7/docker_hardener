package dockerfile

import (
	"reflect"
	"testing"
)

func mustParse(t *testing.T, src string) *File {
	t.Helper()
	f, err := Parse("Dockerfile", []byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return f
}

func TestContinuationsAndComments(t *testing.T) {
	f := mustParse(t, `FROM debian:12
RUN apt-get update && \
    # comment inside a continuation is skipped
    apt-get install -y \

        curl
CMD ["curl"]
`)
	if got := len(f.Instructions); got != 3 {
		t.Fatalf("want 3 instructions, got %d", got)
	}
	run := f.Instructions[1]
	if run.StartLine != 2 || run.EndLine != 6 {
		t.Errorf("RUN lines = %d-%d, want 2-6", run.StartLine, run.EndLine)
	}
	want := "apt-get update &&     apt-get install -y         curl"
	if run.Value != want {
		t.Errorf("Value = %q, want %q", run.Value, want)
	}
	cmd := f.Instructions[2]
	if !cmd.IsJSON || !reflect.DeepEqual(cmd.JSON, []string{"curl"}) {
		t.Errorf("CMD exec form not detected: %+v", cmd)
	}
}

func TestEscapeDirective(t *testing.T) {
	f := mustParse(t, "# escape=`\nFROM mcr.microsoft.com/windows/servercore\nRUN dir `\n  c:\\\n")
	if f.Escape != '`' {
		t.Fatalf("escape not picked up")
	}
	if got := f.Instructions[1].Value; got != "dir   c:\\" {
		t.Errorf("Value = %q", got)
	}
}

func TestHeredoc(t *testing.T) {
	f := mustParse(t, `FROM alpine:3.20
RUN <<EOF
apk add curl
echo done
EOF
USER app
`)
	run := f.Instructions[1]
	if len(run.Heredocs) != 1 || run.Heredocs[0].Body != "apk add curl\necho done" {
		t.Fatalf("heredoc = %+v", run.Heredocs)
	}
	if run.EndLine != 5 {
		t.Errorf("EndLine = %d, want 5", run.EndLine)
	}
	if f.Instructions[2].Cmd != "USER" {
		t.Errorf("instruction after heredoc not parsed")
	}
}

func TestStagesAndArgs(t *testing.T) {
	f := mustParse(t, `ARG BASE=python:3.12-slim
FROM --platform=$BUILDPLATFORM golang:1.23 AS Build
FROM ${BASE} AS runtime
FROM runtime
`)
	if len(f.Stages) != 3 {
		t.Fatalf("want 3 stages, got %d", len(f.Stages))
	}
	if f.Stages[0].Name != "build" || f.Stages[0].Platform != "$BUILDPLATFORM" {
		t.Errorf("stage 0 = %+v", f.Stages[0])
	}
	if f.Stages[1].Image != "python:3.12-slim" {
		t.Errorf("ARG not expanded: %q", f.Stages[1].Image)
	}
	if f.Stages[2].Parent != 1 {
		t.Errorf("stage 2 parent = %d, want 1", f.Stages[2].Parent)
	}
	if got := f.RootImage(f.FinalStage()); got != "python:3.12-slim" {
		t.Errorf("RootImage = %q", got)
	}
	if f.Shipped(f.Stages[0]) || !f.Shipped(f.Stages[1]) {
		t.Errorf("Shipped wrong")
	}
}

func TestIgnoreComments(t *testing.T) {
	f := mustParse(t, `# hardener:ignore-file DH501
FROM debian:12
# hardener:ignore DH402, dh403 -- we need the recommends here
RUN apt-get install -y curl
RUN true
`)
	run := f.Instructions[1]
	for _, id := range []string{"DH402", "DH403", "DH501"} {
		if !f.Ignored(id, run) {
			t.Errorf("%s should be ignored", id)
		}
	}
	if f.Ignored("DH402", f.Instructions[2]) {
		t.Errorf("ignore leaked to the next instruction")
	}
}

func TestKeyValues(t *testing.T) {
	f := mustParse(t, `FROM scratch
ENV A=1 B="two words" C
ENV LEGACY some value
`)
	got := KeyValues(f.Instructions[1])
	want := []KV{{"A", "1", true}, {"B", "two words", true}, {"C", "", false}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v", got)
	}
	legacy := KeyValues(f.Instructions[2])
	if len(legacy) != 1 || legacy[0].Value != "some value" {
		t.Errorf("legacy = %+v", legacy)
	}
}

func TestParseImage(t *testing.T) {
	cases := map[string]ImageRef{
		"python":                           {Repository: "python"},
		"python:3.12-slim":                 {Repository: "python", Tag: "3.12-slim"},
		"localhost:5000/app:1":             {Registry: "localhost:5000", Repository: "app", Tag: "1"},
		"gcr.io/distroless/static:nonroot": {Registry: "gcr.io", Repository: "distroless/static", Tag: "nonroot"},
		"alpine@sha256:abc":                {Repository: "alpine", Digest: "sha256:abc"},
		"bitnami/redis:7.2":                {Repository: "bitnami/redis", Tag: "7.2"},
	}
	for in, want := range cases {
		if got := ParseImage(in); got != want {
			t.Errorf("ParseImage(%q) = %+v, want %+v", in, got, want)
		}
	}
}

func TestErrors(t *testing.T) {
	for _, src := range []string{"", "# only a comment\n", "RUN echo hi\n"} {
		if _, err := Parse("x", []byte(src)); err == nil {
			t.Errorf("expected error for %q", src)
		}
	}
}
