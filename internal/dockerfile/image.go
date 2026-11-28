package dockerfile

import "strings"

// ImageRef is a parsed image reference: [registry/]repository[:tag][@digest].
type ImageRef struct {
	Registry   string
	Repository string // without registry, e.g. "library/python" or "distroless/static"
	Tag        string
	Digest     string
}

// Name returns the last path element of the repository, e.g. "python".
func (r ImageRef) Name() string {
	return r.Repository[strings.LastIndex(r.Repository, "/")+1:]
}

// ParseImage splits an image reference. It is deliberately forgiving: it
// never fails, it just leaves fields empty.
func ParseImage(ref string) ImageRef {
	var r ImageRef
	if at := strings.Index(ref, "@"); at >= 0 {
		r.Digest = ref[at+1:]
		ref = ref[:at]
	}
	if slash := strings.LastIndex(ref, "/"); strings.LastIndex(ref, ":") > slash {
		colon := strings.LastIndex(ref, ":")
		r.Tag = ref[colon+1:]
		ref = ref[:colon]
	}
	if first, rest, ok := strings.Cut(ref, "/"); ok &&
		(strings.ContainsAny(first, ".:") || first == "localhost") {
		r.Registry = first
		ref = rest
	}
	r.Repository = ref
	return r
}

// IsDynamic reports whether the reference still contains unresolved
// variables, so nothing can be said about its tag or digest.
func IsDynamic(ref string) bool { return strings.Contains(ref, "$") }
