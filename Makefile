BINARY  := docker-hardener
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(shell date -u +%Y-%m-%dT%H:%M:%SZ)

.PHONY: build test cover lint fmt docs golden demo image clean

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/docker-hardener

test:
	go test -race ./...

cover:
	go test -coverprofile=coverage.out ./... && go tool cover -func=coverage.out | tail -1

lint:
	golangci-lint run

fmt:
	gofmt -w .

# Regenerate the rule reference from the code.
docs: build
	./bin/$(BINARY) rules --format markdown > docs/RULES.md

# Update fixer golden files after an intended change to a fix.
golden:
	go test ./internal/fixer -update

demo: build
	-./bin/$(BINARY) lint examples/insecure.Dockerfile
	-./bin/$(BINARY) fix examples/insecure.Dockerfile

image:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) -t $(BINARY):$(VERSION) .
	./bin/$(BINARY) lint Dockerfile --fail-on low

clean:
	rm -rf bin dist coverage.out
