# docker-hardener

[![ci](https://github.com/mella7/docker_hardener/actions/workflows/ci.yml/badge.svg)](https://github.com/mella7/docker_hardener/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.23%2B-00ADD8)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A security linter for Dockerfiles that also fixes what it finds.

`docker-hardener` reads a Dockerfile, checks it against 22 rules (root
containers, secrets in `ENV` and build args, `curl | sh`, disabled TLS checks,
unpinned base images and more), gives it a 0-100 hardening score, and rewrites
the parts that can be fixed without guessing. It ships as one static binary
with no dependencies outside the Go standard library, and plugs into CI through
SARIF, GitHub annotations or a ready-made GitHub Action.

```console
$ docker-hardener lint examples/insecure.Dockerfile
examples/insecure.Dockerfile

     2 | FROM python:latest
         HIGH     DH101  final stage runs as root: there is no USER instruction  [fixable]
         MEDIUM   DH201  base image "python:latest" uses the :latest tag
         LOW      DH501  final image has no HEALTHCHECK
         INFO     DH202  base image "python:latest" is not pinned by digest

     5 | ENV DATABASE_PASSWORD=changeme123
         CRITICAL DH301  ENV DATABASE_PASSWORD holds a literal secret value

     6 | ARG GITHUB_TOKEN
         HIGH     DH305  ARG GITHUB_TOKEN: build args are visible in image history

    14 | RUN curl -sSL https://install.example.com/setup.sh | bash
         HIGH     DH204  pipes curl output straight into bash
         LOW      DH502  RUN uses a pipe but a failure on the left side would be ignored  [fixable]

    20 | COPY config/.env /app/.env
         HIGH     DH302  copies config/.env into the image
  ...

  19 findings: 1 critical, 4 high, 8 medium, 5 low, 1 info - 7 auto-fixable, run `docker-hardener fix`
  Hardening score: 12/100 (F)
```

## Install

```sh
go install github.com/mella7/docker_hardener/cmd/docker-hardener@latest
```

Or grab a binary for Linux, macOS or Windows from the
[releases page](https://github.com/mella7/docker_hardener/releases), or use the
container image (distroless, runs as non-root):

```sh
docker run --rm -v "$PWD:/work:ro" ghcr.io/mella7/docker-hardener:0.1 lint Dockerfile
```

To build from source: `make build` puts the binary in `bin/`.

## Usage

### lint

```sh
docker-hardener lint                          # ./Dockerfile
docker-hardener lint services/                # every Dockerfile, *.Dockerfile, Dockerfile.* and Containerfile below it
docker-hardener lint Dockerfile --format json
docker-hardener lint . --format sarif -o docker-hardener.sarif
docker-hardener lint Dockerfile --fail-on critical --min-score 80
docker-hardener lint Dockerfile --ignore DH202,DH501
cat Dockerfile | docker-hardener lint -
```

Formats: `text` (default), `json`, `sarif` (GitHub code scanning, GitLab,
DefectDojo...) and `github` (workflow annotations that show up on the PR diff).

### fix

`fix` prints a unified diff by default and changes nothing. Add `--write` to
apply it.

```console
$ docker-hardener fix examples/insecure.Dockerfile
--- a/examples/insecure.Dockerfile
+++ b/examples/insecure.Dockerfile
@@ -1,5 +1,6 @@
 # A deliberately bad Dockerfile, used in the README and in CI.
 FROM python:latest
+SHELL ["/bin/bash", "-o", "pipefail", "-c"]

 ENV APP_HOME=/app
 ENV DATABASE_PASSWORD=changeme123
@@ -8,18 +9,23 @@
 WORKDIR $APP_HOME

 RUN apt-get update
-RUN apt-get install -y curl git gcc libpq-dev sudo
+RUN apt-get install --no-install-recommends -y curl git gcc libpq-dev sudo && rm -rf /var/lib/apt/lists/*

 # vendor installer
 RUN curl -sSL https://install.example.com/setup.sh | bash

-ADD requirements.txt .
-RUN pip install -r requirements.txt
+COPY requirements.txt .
+RUN pip install --no-cache-dir -r requirements.txt

-ADD . .
+COPY . .
 COPY config/.env /app/.env

 RUN chmod -R 777 /app

+# Drop root: run as an unprivileged user
+RUN groupadd --system --gid 10001 app \
+    && useradd --system --uid 10001 --gid app --no-create-home --shell /usr/sbin/nologin app
+USER app
+
 EXPOSE 8000 22
 CMD ["python", "app.py"]
examples/insecure.Dockerfile: Would apply 7 fixes. Score 12 (F) -> 20 (F)
12 findings left to fix by hand:
  critical line 6    DH301  ENV DATABASE_PASSWORD holds a literal secret value
  high     line 15   DH204  pipes curl output straight into bash
  ...
Run again with --write to apply.
```

Some details on how the fixes behave:

- Only the lines a fix touches change. Comments, blank lines, indentation and
  the continuation style of the file stay as they were (including
  `# escape=` backtick files).
- Fixes are picked per base image. The non-root user is created with
  `useradd` on Debian/Ubuntu/RHEL-family images, `adduser` on Alpine, and
  switched to the existing `node`, `$APP_UID` or `nonroot` user on Node, .NET
  and distroless images. Official server images like `nginx` or `postgres`
  get a finding but no fix, because they drop privileges in their entrypoint
  and a blind `USER` would break them.
- Hygiene rules (apt/apk/pip caches) only look at stages that end up in the
  final image. Caches in a builder stage do not matter.
- Running `fix` twice gives the same result as running it once. The test
  suite checks this for every golden file.
- The things that need a human (secrets, `curl | sh`, choosing a version tag)
  are listed after the diff.

Other flags: `--only DH101,DH401` to apply selected fixes, `-o file` to write
somewhere else, and `--check` to exit 1 when fixes are pending (handy in
pre-commit or CI).

### scan

`scan` runs [Trivy](https://trivy.dev) against a built image and turns its
JSON into a short summary: counts per severity, how many CVEs already have a
fixed version, and the worst ones first (fixable before unfixable).

```sh
docker-hardener scan myapp:1.4.2
docker-hardener scan python:3.12-slim --fail-on high --ignore-unfixed
docker-hardener scan myapp:1.4.2 --format json > cves.json
```

Trivy has to be installed (or passed with `--trivy /path/to/trivy`). The
default `--fail-on` for scans is `critical`, since almost every image has some
high CVEs without a fix.

### rules

```sh
docker-hardener rules           # table of all rules
docker-hardener rules DH101     # explain one rule (ID or name)
```

## Rules

| Category | Rules |
|----------|-------|
| Privileges | `DH101` root user, `DH102` sudo, `DH103` world-writable files, `DH104` SSH exposed |
| Supply chain | `DH201` latest/no tag, `DH202` no digest pin, `DH203` `ADD <url>` without checksum, `DH204` `curl \| sh`, `DH205` TLS or signature checks disabled |
| Secrets | `DH301` secret in `ENV`, `DH302` key or credential file copied, `DH303` hard-coded token or key, `DH304` `COPY .` without `.dockerignore`, `DH305` secret build arg |
| Attack surface | `DH401` `ADD` for local files, `DH402` apt recommends, `DH403` package cache, `DH404` `apt-get update` alone, `DH405` apk cache, `DH406` pip cache |
| Runtime | `DH501` no `HEALTHCHECK`, `DH502` pipes without `pipefail` |

Every rule, with the reasoning behind it, the fix and its
[CIS Docker Benchmark](https://www.cisecurity.org/benchmark/docker) mapping,
is in [docs/RULES.md](docs/RULES.md). That file is generated from the code
(`make docs`) and CI fails if it drifts.

### Suppressing a finding

Put a comment directly above the instruction. Anything after `--` is a reason
for the next person who reads the file:

```dockerfile
# hardener:ignore DH501 -- runs on Kubernetes, probes are defined in the chart
FROM gcr.io/distroless/static-debian12:nonroot
```

`# hardener:ignore-file DH202` anywhere in the file turns a rule off for the
whole file, and `--ignore` does the same from the command line.

## Hardening score

Each finding takes a share of whatever score is left: 35% for critical, 20% for
high, 8% for medium, 3% for low, nothing for info. One high finding leaves 80,
two leave 64. The score never reaches zero, so fixing anything always moves it,
and a rule counts at most twice so one noisy rule cannot sink an otherwise good
file. Grades: A from 90, B from 80, C from 70, D from 60, F below.

Use `--min-score` in CI if you would rather gate on the score than on severity.

## CI

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write   # only needed for the SARIF upload

steps:
  - uses: actions/checkout@v4
  - uses: mella7/docker_hardener@v0.1.0
    with:
      path: Dockerfile services/
      fail-on: high
      sarif-file: docker-hardener.sarif
  - uses: github/codeql-action/upload-sarif@v3
    if: always()
    with:
      sarif_file: docker-hardener.sarif
```

Findings show up as annotations on the pull request, the text report goes into
the job summary, and with the SARIF upload they also land in the repository's
Security tab. The action passes its inputs through environment variables, not
string interpolation, so a crafted input cannot inject shell commands.

### GitLab CI

```yaml
dockerfile-lint:
  image:
    name: ghcr.io/mella7/docker-hardener:0.1
    entrypoint: [""]
  script:
    - docker-hardener lint . --format sarif -o docker-hardener.sarif --fail-on none
    - docker-hardener lint . --fail-on high
  artifacts:
    when: always
    paths: [docker-hardener.sarif]
```

### pre-commit

```yaml
repos:
  - repo: https://github.com/mella7/docker_hardener
    rev: v0.1.0
    hooks:
      - id: docker-hardener
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | No finding at or above `--fail-on`, score at or above `--min-score` |
| 1 | Findings above the threshold (or `fix --check` has pending fixes) |
| 2 | Usage error, unreadable or invalid Dockerfile, Trivy failure |

## How it works

```
cmd/docker-hardener     entry point
internal/dockerfile     parser: continuations, heredocs, escape directive, flags,
                        exec form, stages and their parents, global ARG expansion
internal/rules          the rules, a small shell tokenizer, base image detection, scoring
internal/fixer          applies fixes as line edits on the original text
internal/diff           unified diff (LCS based)
internal/report         text, JSON, SARIF 2.1.0, GitHub annotations
internal/scan           Trivy runner and summary
```

The parser keeps the exact source text and line range of every instruction.
Rules never edit text themselves: a finding carries a small fix function that
asks the fixer to transform one instruction or insert lines after a given line.
The fixer applies all of them in one pass, so several fixes on the same `RUN`
compose (add `--no-install-recommends`, then append the cache cleanup), and the
file is re-parsed and re-linted afterwards to report the new score.

RUN commands are tokenized with a quote-aware shell splitter, so
`sudo apt-get install`, `env DEBIAN_FRONTEND=noninteractive apt-get ...` and
`python -m pip install` are all recognised, and `a || b` is not mistaken for a
pipe.

The project dogfoods itself: its own [Dockerfile](Dockerfile) is a cross-compiling
multi-stage build on a distroless non-root base, and CI lints it with
`--fail-on low` through the action in this repo.

## Development

```sh
make test     # go test -race ./...
make lint     # golangci-lint
make docs     # regenerate docs/RULES.md
make golden   # refresh fixer golden files after an intended change
make demo     # lint and fix the insecure example
```

Adding a rule: write it in the matching `internal/rules/rules_*.go` file, add
cases to `rules_test.go` (one that must fire, one that must not), and if it has
a fix, add a Dockerfile to `internal/fixer/testdata` and run `make golden`.

## License

[MIT](LICENSE)
