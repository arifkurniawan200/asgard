package auth

import "testing"

func TestValidateRedirectURL(t *testing.T) {
	authHost := "auth.asgard.localhost"
	allowed := []string{"whoami.asgard.localhost", "grafana.asgard.localhost"}

	validCases := []struct {
		name      string
		raw       string
		allowHTTP bool
		want      string
	}{
		{
			name: "registered app https",
			raw:  "https://grafana.asgard.localhost/dashboards?orgId=1",
			want: "https://grafana.asgard.localhost/dashboards?orgId=1",
		},
		{
			name: "auth host case-insensitive",
			raw:  "HTTPS://AUTH.ASGARD.LOCALHOST/admin/users",
			want: "https://AUTH.ASGARD.LOCALHOST/admin/users",
		},
		{
			name:      "http allowed only when allowHTTP true",
			raw:       "http://whoami.asgard.localhost/test",
			allowHTTP: true,
			want:      "http://whoami.asgard.localhost/test",
		},
		{
			name: "safe relative path",
			raw:  "/portal?tab=apps",
			want: "/portal?tab=apps",
		},
	}

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ValidateRedirectURL(tc.raw, authHost, allowed, tc.allowHTTP)
			if !ok {
				t.Fatalf("expected valid redirect for %q, got rejected", tc.raw)
			}
			if got != tc.want {
				t.Fatalf("expected %q, got %q", tc.want, got)
			}
		})
	}

	evilCases := []struct {
		name      string
		raw       string
		allowHTTP bool
	}{
		{name: "empty", raw: ""},
		{name: "external domain", raw: "https://evil.example.com/phish"},
		{name: "subdomain suffix trick", raw: "https://grafana.asgard.localhost.evil.com/"},
		{name: "protocol relative", raw: "//evil.example.com/login"},
		{name: "backslash confusion", raw: "https://whoami.asgard.localhost\\@evil.com"},
		{name: "relative backslash", raw: "/\\evil.com"},
		{name: "userinfo @ trick", raw: "https://whoami.asgard.localhost@evil.com/"},
		{name: "javascript scheme", raw: "javascript:alert(1)"},
		{name: "data scheme", raw: "data:text/html,<script>alert(1)</script>"},
		{name: "http rejected when allowHTTP false", raw: "http://whoami.asgard.localhost/", allowHTTP: false},
		{name: "crlf injection", raw: "https://whoami.asgard.localhost/\r\nSet-Cookie: a=b"},
	}

	for _, tc := range evilCases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ValidateRedirectURL(tc.raw, authHost, allowed, tc.allowHTTP)
			if ok || got != DefaultPortalRedirect {
				t.Fatalf("expected rejection to /portal for %q, got=(%q, %v)", tc.raw, got, ok)
			}
		})
	}
}
