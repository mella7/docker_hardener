package rules

import (
	"strings"

	"github.com/mella7/docker_hardener/internal/dockerfile"
)

// family is a rough classification of a base image, used to pick fixes that
// actually work on that image (useradd vs adduser, bash vs ash, ...).
type family int

const (
	famUnknown family = iota
	famDebian
	famRHEL
	famRHELMinimal
	famAlpine
	famDistroless
	famScratch
	famNode
	famDotnet
	famWindows
	famService        // official server images that drop privileges themselves
	famNonRootDefault // images that already run as a non-root user
)

var (
	debianLike = set("debian", "ubuntu", "python", "golang", "ruby", "php", "openjdk",
		"eclipse-temurin", "maven", "gradle", "rust", "buildpack-deps", "perl",
		"r-base", "julia", "elixir", "erlang", "haskell", "clojure")
	rhelLike = set("centos", "fedora", "rockylinux", "almalinux", "oraclelinux",
		"amazonlinux", "ubi", "ubi8", "ubi9", "ubi10")
	serviceImages = set("nginx", "httpd", "postgres", "mysql", "mariadb", "redis",
		"mongo", "rabbitmq", "wordpress", "elasticsearch")
)

func set(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, i := range items {
		m[i] = true
	}
	return m
}

func imageFamily(image string) family {
	if strings.EqualFold(image, "scratch") {
		return famScratch
	}
	if dockerfile.IsDynamic(image) {
		return famUnknown
	}
	ref := dockerfile.ParseImage(strings.ToLower(image))
	name, repo, tag := ref.Name(), ref.Repository, ref.Tag
	switch {
	case strings.Contains(repo, "windows") || strings.Contains(repo, "nanoserver") || strings.Contains(repo, "servercore"):
		return famWindows
	case strings.Contains(repo, "distroless"):
		if strings.Contains(tag, "nonroot") {
			return famNonRootDefault
		}
		return famDistroless
	case ref.Registry == "cgr.dev", strings.HasPrefix(repo, "bitnami/"),
		strings.Contains(name, "unprivileged"), strings.Contains(name, "rootless"):
		return famNonRootDefault
	case ref.Registry == "mcr.microsoft.com" && strings.HasPrefix(repo, "dotnet/"):
		return famDotnet
	case name == "node":
		return famNode
	case serviceImages[name]:
		return famService
	case name == "alpine" || strings.Contains(tag, "alpine"):
		return famAlpine
	case strings.HasPrefix(name, "ubi") && (strings.Contains(name, "minimal") || strings.Contains(name, "micro")):
		return famRHELMinimal
	case rhelLike[name]:
		return famRHEL
	case debianLike[name]:
		return famDebian
	}
	return famUnknown
}

func isAlpineImage(image string) bool {
	ref := dockerfile.ParseImage(strings.ToLower(image))
	return ref.Name() == "alpine" || strings.Contains(ref.Tag, "alpine")
}

// nonRootLines returns the instructions that create (if needed) and switch to
// an unprivileged user, or nil when there is no safe generic fix.
func nonRootLines(fam family) []string {
	const uid = "10001"
	switch fam {
	case famDebian, famRHEL:
		return []string{
			"RUN groupadd --system --gid " + uid + " app \\",
			"    && useradd --system --uid " + uid + " --gid app --no-create-home --shell /usr/sbin/nologin app",
			"USER app",
		}
	case famAlpine:
		return []string{
			"RUN addgroup -S -g " + uid + " app \\",
			"    && adduser -S -D -H -u " + uid + " -G app -s /sbin/nologin app",
			"USER app",
		}
	case famNode:
		return []string{"USER node"}
	case famDotnet:
		return []string{"USER $APP_UID"}
	case famDistroless:
		return []string{"USER nonroot:nonroot"}
	case famWindows:
		return []string{"USER ContainerUser"}
	case famScratch, famRHELMinimal, famUnknown:
		// A numeric UID works without a passwd entry.
		return []string{"USER " + uid + ":" + uid}
	}
	return nil
}

// pipefailShell returns a SHELL instruction enabling pipefail for the image,
// or "" if we cannot tell which shell it ships.
func pipefailShell(image string) string {
	switch fam := imageFamily(image); {
	case fam == famAlpine, (fam == famNode || fam == famService) && isAlpineImage(image):
		return `SHELL ["/bin/ash", "-o", "pipefail", "-c"]`
	case fam == famDebian, fam == famRHEL, fam == famNode, fam == famService, fam == famDotnet:
		return `SHELL ["/bin/bash", "-o", "pipefail", "-c"]`
	}
	return ""
}
