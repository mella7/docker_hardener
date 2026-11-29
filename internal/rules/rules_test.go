package rules

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/mella7/docker_hardener/internal/dockerfile"
)

func lint(t *testing.T, src string) []Finding {
	t.Helper()
	f, err := dockerfile.Parse("Dockerfile", []byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return Lint(f, Options{})
}

func ruleSet(fs []Finding) map[string]bool {
	m := map[string]bool{}
	for _, f := range fs {
		m[f.RuleID] = true
	}
	return m
}

// Each case lists rules that must fire and rules that must not.
var cases = []struct {
	name     string
	src      string
	want     []string
	dontWant []string
}{
	{
		name: "root by default",
		src:  "FROM debian:12\nRUN true\nCMD [\"app\"]\n",
		want: []string{"DH101"},
	},
	{
		name:     "non-root user set",
		src:      "FROM debian:12\nUSER 1000\n",
		dontWant: []string{"DH101"},
	},
	{
		name: "switches back to root",
		src:  "FROM debian:12\nUSER app\nUSER root\n",
		want: []string{"DH101"},
	},
	{
		name:     "user inherited from earlier stage",
		src:      "FROM debian:12 AS base\nUSER app\nFROM base\nCMD [\"x\"]\n",
		dontWant: []string{"DH101"},
	},
	{
		name:     "distroless nonroot runs unprivileged already",
		src:      "FROM gcr.io/distroless/static-debian12:nonroot\n",
		dontWant: []string{"DH101", "DH201"},
	},
	{
		name: "sudo",
		src:  "FROM ubuntu:24.04\nRUN sudo apt-get update && apt-get install -y sudo\n",
		want: []string{"DH102"},
	},
	{
		name: "chmod 777 and o+w",
		src:  "FROM alpine:3.20\nRUN chmod -R 777 /app\nCOPY --chmod=o+w a /a\n",
		want: []string{"DH103"},
	},
	{
		name:     "chmod 755 is fine",
		src:      "FROM alpine:3.20\nRUN chmod 755 /app && chmod u+x /bin/x\n",
		dontWant: []string{"DH103"},
	},
	{
		name: "ssh",
		src:  "FROM alpine:3.20\nEXPOSE 8080 22/tcp\n",
		want: []string{"DH104"},
	},
	{
		name: "latest and untagged",
		src:  "FROM node AS a\nFROM python:latest\n",
		want: []string{"DH201", "DH202"},
	},
	{
		name:     "digest pinned, stage refs and scratch are fine",
		src:      "FROM alpine:3.20@sha256:abc AS a\nFROM a\nFROM scratch\n",
		dontWant: []string{"DH201", "DH202"},
	},
	{
		name:     "unresolved ARG base is skipped",
		src:      "ARG BASE\nFROM $BASE\n",
		dontWant: []string{"DH201", "DH202"},
	},
	{
		name: "ADD url without checksum",
		src:  "FROM alpine:3.20\nADD https://example.com/tool.tgz /tmp/\n",
		want: []string{"DH203"},
	},
	{
		name:     "ADD url with checksum",
		src:      "FROM alpine:3.20\nADD --checksum=sha256:aa https://example.com/tool.tgz /tmp/\n",
		dontWant: []string{"DH203", "DH401"},
	},
	{
		name: "curl pipe sh",
		src:  "FROM debian:12\nRUN curl -fsSL https://get.example.com | sudo bash -s --\n",
		want: []string{"DH204"},
	},
	{
		name: "sh -c $(curl)",
		src:  "FROM debian:12\nRUN sh -c \"$(curl -fsSL https://x.io/install.sh)\"\n",
		want: []string{"DH204"},
	},
	{
		name:     "curl into a file is fine",
		src:      "FROM debian:12\nRUN curl -fsSLo /tmp/x.sh https://x.io/x.sh && sha256sum -c sums && sh /tmp/x.sh\n",
		dontWant: []string{"DH204"},
	},
	{
		name: "insecure flags",
		src:  "FROM debian:12\nRUN curl -sSLk https://x.io/a -o a\nRUN pip install --trusted-host pypi.org x\nENV NODE_TLS_REJECT_UNAUTHORIZED=0\n",
		want: []string{"DH205"},
	},
	{
		name: "plain http download",
		src:  "FROM debian:12\nRUN wget http://example.com/a.tar.gz\n",
		want: []string{"DH205"},
	},
	{
		name: "secret in env",
		src:  "FROM alpine:3.20\nENV DB_PASSWORD=hunter2 API_URL=https://x\n",
		want: []string{"DH301"},
	},
	{
		name:     "not secrets",
		src:      "FROM python:3.12\nENV GPG_KEY=7169605F62C751356D054A26A821E680E5FA6305 TOKEN_URL=https://x PASSWORD_FILE=/run/secrets/db\n",
		dontWant: []string{"DH301", "DH303", "DH305"},
	},
	{
		name: "secret build arg",
		src:  "ARG NPM_TOKEN\nFROM node:22\nARG GITHUB_TOKEN=abc\n",
		want: []string{"DH305"},
	},
	{
		name: "sensitive files",
		src:  "FROM alpine:3.20\nCOPY .env /app/.env\nCOPY certs/server.key /etc/ssl/\n",
		want: []string{"DH302"},
	},
	{
		name:     "example env file is fine",
		src:      "FROM alpine:3.20\nCOPY .env.example /app/\nCOPY id_rsa.pub /root/\n",
		dontWant: []string{"DH302"},
	},
	{
		name: "hard-coded token",
		src:  "FROM alpine:3.20\nRUN git clone https://oauth2:glpat-abcdefghijklmnopqrstu@gitlab.com/x/y.git\n",
		want: []string{"DH303"},
	},
	{
		name: "aws key",
		src:  "FROM alpine:3.20\nRUN aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE\n",
		want: []string{"DH303"},
	},
	{
		name:     "url credentials from variables are not literal",
		src:      "FROM alpine:3.20\nRUN git clone https://${USER}:${TOKEN}@github.com/x/y\n",
		dontWant: []string{"DH303"},
	},
	{
		name: "ADD local file",
		src:  "FROM alpine:3.20\nADD app.py /app/\n",
		want: []string{"DH401"},
	},
	{
		name:     "ADD local tarball is a legit use",
		src:      "FROM alpine:3.20\nADD rootfs.tar.xz /\n",
		dontWant: []string{"DH401"},
	},
	{
		name: "apt hygiene",
		src:  "FROM debian:12\nRUN apt-get update && apt-get install -y curl\n",
		want: []string{"DH402", "DH403"},
	},
	{
		name:     "apt done right",
		src:      "FROM debian:12\nRUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*\n",
		dontWant: []string{"DH402", "DH403", "DH404"},
	},
	{
		name:     "apt with cache mount",
		src:      "FROM debian:12\nRUN --mount=type=cache,target=/var/lib/apt --mount=type=cache,target=/var/cache/apt apt-get update && apt-get install -y --no-install-recommends curl\n",
		dontWant: []string{"DH403"},
	},
	{
		name:     "hygiene rules skip build-only stages",
		src:      "FROM debian:12 AS build\nRUN apt-get update && apt-get install -y gcc\nFROM gcr.io/distroless/static-debian12:nonroot\nCOPY --from=build /out /out\n",
		dontWant: []string{"DH402", "DH403"},
	},
	{
		name: "yum cache",
		src:  "FROM rockylinux:9\nRUN dnf install -y nginx\n",
		want: []string{"DH403"},
	},
	{
		name: "update alone",
		src:  "FROM debian:12\nRUN apt-get update\nRUN apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*\n",
		want: []string{"DH404"},
	},
	{
		name: "apk cache",
		src:  "FROM alpine:3.20\nRUN apk add curl\n",
		want: []string{"DH405"},
	},
	{
		name:     "apk no-cache",
		src:      "FROM alpine:3.20\nRUN apk add --no-cache curl\n",
		dontWant: []string{"DH405"},
	},
	{
		name: "pip cache",
		src:  "FROM python:3.12-slim\nRUN pip install -r requirements.txt && python -m pip install gunicorn\n",
		want: []string{"DH406"},
	},
	{
		name:     "pip env disables cache",
		src:      "FROM python:3.12-slim\nENV PIP_NO_CACHE_DIR=1\nRUN pip install flask\n",
		dontWant: []string{"DH406"},
	},
	{
		name:     "healthcheck present",
		src:      "FROM alpine:3.20\nHEALTHCHECK CMD [\"/app\", \"health\"]\n",
		dontWant: []string{"DH501"},
	},
	{
		name: "pipe without pipefail",
		src:  "FROM debian:12\nRUN curl -fsSL https://x.io/a.tgz | tar xz\n",
		want: []string{"DH502"},
	},
	{
		name:     "pipefail via SHELL",
		src:      "FROM debian:12\nSHELL [\"/bin/bash\", \"-o\", \"pipefail\", \"-c\"]\nRUN curl -fsSL https://x.io/a.tgz | tar xz\n",
		dontWant: []string{"DH502"},
	},
	{
		name:     "pipefail via set",
		src:      "FROM debian:12\nRUN set -euo pipefail; curl -fsSL https://x.io/a.tgz | tar xz\n",
		dontWant: []string{"DH502"},
	},
	{
		name:     "|| is not a pipe",
		src:      "FROM debian:12\nRUN test -f /x || touch /x\n",
		dontWant: []string{"DH502"},
	},
	{
		name:     "PowerShell pipes are not shell pipes",
		src:      "FROM debian:12\nSHELL [\"pwsh\", \"-Command\"]\nRUN Get-Item x | Out-Null\n",
		dontWant: []string{"DH502"},
	},
	{
		name:     "Windows base images skip pipefail",
		src:      "FROM mcr.microsoft.com/windows/servercore:ltsc2022\nRUN dir | findstr x\nUSER ContainerUser\n",
		dontWant: []string{"DH502", "DH101"},
	},
	{
		name: "ssh server installed",
		src:  "FROM debian:12\nRUN apt-get install -y --no-install-recommends openssh-server=1:9.2p1-2 && rm -rf /var/lib/apt/lists/*\nUSER app\n",
		want: []string{"DH104"},
	},
	{
		name:     "ssh client is fine",
		src:      "FROM alpine:3.20\nRUN apk add --no-cache openssh-client\nUSER app\n",
		dontWant: []string{"DH104"},
	},
	{
		name: "shell form CMD",
		src:  "FROM debian:12\nCMD python app.py\n",
		want: []string{"DH503"},
	},
	{
		name:     "exec form and exec in shell form are fine",
		src:      "FROM debian:12\nENTRYPOINT [\"/app\"]\nCMD exec gunicorn app:app\n",
		dontWant: []string{"DH503"},
	},
	{
		name:     "only the last CMD counts",
		src:      "FROM debian:12\nCMD bash\nCMD [\"app\"]\n",
		dontWant: []string{"DH503"},
	},
	{
		name:     "build stages do not matter for CMD",
		src:      "FROM debian:12 AS build\nCMD make\nFROM debian:12\nCMD [\"app\"]\n",
		dontWant: []string{"DH503"},
	},
	{
		name:     "inline ignore",
		src:      "FROM debian:12\n# hardener:ignore DH404 -- split on purpose\nRUN apt-get update\n",
		dontWant: []string{"DH404"},
	},
}

func TestRules(t *testing.T) {
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ruleSet(lint(t, tc.src))
			for _, id := range tc.want {
				if !got[id] {
					t.Errorf("expected %s to fire, got %v", id, keys(got))
				}
			}
			for _, id := range tc.dontWant {
				if got[id] {
					t.Errorf("did not expect %s, got %v", id, keys(got))
				}
			}
		})
	}
}

func TestDockerignore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Dockerfile")
	src := []byte("FROM alpine:3.20\nCOPY . /app\n")
	if err := os.WriteFile(path, src, 0o644); err != nil {
		t.Fatal(err)
	}
	f, _ := dockerfile.Parse(path, src)
	if !ruleSet(Lint(f, Options{}))["DH304"] {
		t.Fatal("expected DH304 without .dockerignore")
	}
	if err := os.WriteFile(filepath.Join(dir, ".dockerignore"), []byte(".git\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ruleSet(Lint(f, Options{}))["DH304"] {
		t.Fatal("DH304 should be quiet once .dockerignore exists")
	}
}

func TestDisabled(t *testing.T) {
	f, _ := dockerfile.Parse("Dockerfile", []byte("FROM debian:12\n"))
	if ruleSet(Lint(f, Options{Disabled: map[string]bool{"DH101": true}}))["DH101"] {
		t.Fatal("disabled rule fired")
	}
}

func TestRuleMetadata(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range All() {
		if seen[r.ID] || seen[r.Name] {
			t.Errorf("duplicate rule %s/%s", r.ID, r.Name)
		}
		seen[r.ID], seen[r.Name] = true, true
		if r.Title == "" || r.Description == "" || r.Remediation == "" || r.check == nil {
			t.Errorf("rule %s is missing metadata", r.ID)
		}
		if strings.Contains(r.Description+r.Remediation, "\u2014") {
			t.Errorf("rule %s uses an em dash", r.ID)
		}
	}
}

func TestRedaction(t *testing.T) {
	fs := lint(t, "FROM alpine:3.20\nRUN git clone https://deploy:hunter2@git.example.com/x.git\nRUN echo ghp_abcdefghijklmnopqrstuvwxyz0123456789AB\n")
	var msgs []string
	for _, f := range fs {
		if f.RuleID == "DH303" {
			msgs = append(msgs, f.Message)
		}
	}
	joined := strings.Join(msgs, "\n")
	if !strings.Contains(joined, "https://deploy:****@") || strings.Contains(joined, "hunter2") || strings.Contains(joined, "abcdefgh") {
		t.Errorf("secrets not redacted properly:\n%s", joined)
	}
}

func TestScore(t *testing.T) {
	if s, g := Score(nil); s != 100 || g != "A" {
		t.Errorf("empty = %d %s", s, g)
	}
	many := make([]Finding, 10)
	for i := range many {
		many[i] = Finding{RuleID: "DH402", Severity: Low}
	}
	if s, _ := Score(many); s != 94 {
		t.Errorf("repeated findings should be capped, got %d", s)
	}
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestCreatedUser(t *testing.T) {
	cases := map[string]string{
		"useradd -r -u 1001 -g app appuser":               "appuser",
		"useradd -ms /bin/bash dev":                       "dev",
		"adduser -D -u 1000 -G www www":                   "www",
		"adduser --system --group --home /srv svc":        "svc",
		"adduser app staff":                               "app",
		"groupadd -r app && useradd --uid=1000 -g app me": "me",
		"useradd $USERNAME":                               "",
		"echo no user here":                               "",
	}
	for script, want := range cases {
		f, err := dockerfile.Parse("Dockerfile", []byte("FROM debian:12\nRUN "+script+"\n"))
		if err != nil {
			t.Fatal(err)
		}
		if got := createdUser(f, f.FinalStage()); got != want {
			t.Errorf("%q: got %q, want %q", script, got, want)
		}
	}
}
