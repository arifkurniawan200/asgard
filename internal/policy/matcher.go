package policy

import (
	"net/url"
	"path"
	"strings"
)

// CleanPath strips query/fragment, unescapes percent encoding, rejects control/backslash
// characters, and resolves dot segments so traversal attempts cannot bypass rules.
func CleanPath(rawPath string) (string, error) {
	p := strings.TrimSpace(rawPath)
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if p == "" {
		return "/", nil
	}
	if strings.Contains(p, "\\") || hasControlChars(p) {
		return "", errMalformedPath
	}

	decoded, err := url.PathUnescape(p)
	if err != nil {
		return "", errMalformedPath
	}
	if strings.Contains(decoded, "\\") || hasControlChars(decoded) {
		return "", errMalformedPath
	}

	if !strings.HasPrefix(decoded, "/") {
		decoded = "/" + decoded
	}
	cleaned := path.Clean(decoded)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned, nil
}

// MatchPath matches a cleaned request path against a segment-based pattern supporting
// exact segments, single-segment "*" (or glob), and recursive "**".
func MatchPath(pattern, cleanedPath string) bool {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return false
	}
	if !strings.HasPrefix(pat, "/") {
		pat = "/" + pat
	}
	pat = path.Clean(pat)

	patSegs := splitSegments(pat)
	pathSegs := splitSegments(cleanedPath)
	return matchSegments(patSegs, pathSegs)
}

// MatchBypass checks whether cleanedPath matches any explicitly configured bypass rule.
func MatchBypass(bypassPaths []string, cleanedPath string) bool {
	for _, raw := range bypassPaths {
		bp, err := CleanPath(raw)
		if err != nil {
			continue
		}
		if MatchPath(bp, cleanedPath) {
			return true
		}
	}
	return false
}

// MatchMethod evaluates HTTP method membership (case-insensitive, "*" matches all).
func MatchMethod(methods []string, method string) bool {
	if len(methods) == 0 {
		return true
	}
	target := strings.ToUpper(strings.TrimSpace(method))
	for _, m := range methods {
		norm := strings.ToUpper(strings.TrimSpace(m))
		if norm == "*" || (target != "" && norm == target) {
			return true
		}
	}
	return false
}

func splitSegments(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func matchSegments(pat, req []string) bool {
	if len(pat) == 0 && len(req) == 0 {
		return true
	}
	if len(pat) > 0 && pat[0] == "**" {
		// "**" matches zero or more path segments.
		if matchSegments(pat[1:], req) {
			return true
		}
		if len(req) > 0 {
			return matchSegments(pat, req[1:])
		}
		return false
	}
	if len(pat) == 0 || len(req) == 0 {
		return false
	}
	if pat[0] == "*" || pat[0] == req[0] {
		return matchSegments(pat[1:], req[1:])
	}
	matched, err := path.Match(pat[0], req[0])
	if err == nil && matched {
		return matchSegments(pat[1:], req[1:])
	}
	return false
}

func hasControlChars(s string) bool {
	for i := range len(s) {
		b := s[i]
		if b < 0x20 || b == 0x7f {
			return true
		}
	}
	return false
}
