package intake

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"ghost/db"
)

// Per-program request headers identify the researcher to the program (for example
// "X-HackerOne-Researcher: <handle>"). GHOST adds them to every live request for that
// program. They are NOT a way to authenticate: a header that carries credentials,
// sessions or tokens would let requests act as an account other than the operator's
// own manual session, and a routing/method header could move a request outside the
// scope the fetch gate checked (Host, X-Original-URL, X-Forwarded-*, method overrides).
// Those are refused here and again by the company_headers CHECK constraints (006).

const maxHeaders = 20

var (
	headerName   = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")
	deniedExact  = map[string]bool{"host": true, "content-length": true, "transfer-encoding": true, "connection": true, "keep-alive": true, "upgrade": true, "te": true, "trailer": true, "expect": true, "proxy-connection": true, "forwarded": true, "via": true, "referer": true, "origin": true}
	deniedPart   = regexp.MustCompile(`(auth|cookie|token|session|secret|passw|api-?key|csrf|xsrf|bearer|credential)`)
	deniedPrefix = regexp.MustCompile(`^(x-forwarded-|x-real-ip|x-client-ip|x-original-|x-rewrite-|x-host|x-http-method|x-method-override|x-envoy-|cf-)`)
)

// ParseHeaderLines turns "Name: value" lines into validated headers. Blank lines are
// ignored. Any invalid line rejects the whole set, so nothing partial is saved.
func ParseHeaderLines(lines []string) ([]db.Header, error) {
	out := []db.Header{}
	seen := map[string]bool{}
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("header %q: expected \"Name: value\"", line)
		}
		h := db.Header{Name: strings.TrimSpace(name), Value: strings.TrimSpace(value)}
		if err := ValidateHeader(h); err != nil {
			return nil, err
		}
		key := strings.ToLower(h.Name)
		if seen[key] {
			return nil, fmt.Errorf("header %s is listed twice", h.Name)
		}
		seen[key] = true
		out = append(out, h)
	}
	if len(out) > maxHeaders {
		return nil, fmt.Errorf("at most %d headers per program", maxHeaders)
	}
	return out, nil
}

// ValidateHeader refuses malformed, credential-bearing and routing headers.
func ValidateHeader(h db.Header) error {
	if !headerName.MatchString(h.Name) {
		return fmt.Errorf("header name %q is not a valid HTTP header name", h.Name)
	}
	low := strings.ToLower(h.Name)
	if deniedExact[low] || deniedPrefix.MatchString(low) {
		return fmt.Errorf("header %s is not allowed: GHOST controls routing, host and method headers itself", h.Name)
	}
	if deniedPart.MatchString(low) {
		return fmt.Errorf("header %s is not allowed: program headers identify the researcher and must not carry credentials, sessions or tokens", h.Name)
	}
	if h.Value == "" || len(h.Value) > 1024 {
		return fmt.Errorf("header %s needs a value of 1 to 1024 bytes", h.Name)
	}
	if strings.IndexFunc(h.Value, unicode.IsControl) >= 0 {
		return fmt.Errorf("header %s value must be a single line without control characters", h.Name)
	}
	return nil
}
