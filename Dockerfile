# syntax=docker/dockerfile:1.7
# docker-hardener's own image. It passes its own lint with --fail-on low.

FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
ARG TARGETOS TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
      -o /out/docker-hardener ./cmd/docker-hardener

# hardener:ignore DH501 -- one-shot CLI, there is no long-running process to health-check
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/docker-hardener /usr/local/bin/docker-hardener
WORKDIR /work
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/docker-hardener"]
CMD ["lint", "Dockerfile"]
