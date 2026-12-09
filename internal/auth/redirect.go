package auth

import (
	"net/url"
	"strings"
)

const DefaultPortalRedirect = "/portal"

// ValidateRedirectURL enforces strict anti-open-redirect validation on ?rd= targets.
// Only safe local relative paths or URLs matching authHost or an enabled ProtectedApp host
// over HTTPS (or HTTP when allowHTTP is true in local dev) are permitted.
func ValidateRedirectURL(rawRD, authHost string, allowedHosts []string, allowHTTP bool) (string, bool) {
	trimmed := strings.TrimSpace(rawRD)
	if trimmed == "" {
		return DefaultPortalRedirect, false
	}

	for i := range len(trimmed) {
		b := trimmed[i]
		if b < 0x20 || b == 0x7f {
			return DefaultPortalRedirect, false
		}
	}
	if strings.Contains(trimmed, "\\") {
		return DefaultPortalRedirect, false
	}

	// Permit safe relative paths on auth host (single leading slash, never "//").
	if strings.HasPrefix(trimmed, "/") {
		if strings.HasPrefix(trimmed, "//") {
			return DefaultPortalRedirect, false
		}
		u, err := url.Parse(trimmed)
		if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
			return DefaultPortalRedirect, false
		}
		return u.RequestURI(), true
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return DefaultPortalRedirect, false
	}
	if u.User != nil {
		return DefaultPortalRedirect, false
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// Always allowed for registered hosts.
	case "http":
		if !allowHTTP {
			return DefaultPortalRedirect, false
		}
	default:
		return DefaultPortalRedirect, false
	}

	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return DefaultPortalRedirect, false
	}

	if strings.EqualFold(host, strings.TrimSpace(authHost)) {
		return u.String(), true
	}
	for _, allowed := range allowedHosts {
		if strings.EqualFold(host, strings.TrimSpace(allowed)) {
			return u.String(), true
		}
	}

	return DefaultPortalRedirect, false
}
