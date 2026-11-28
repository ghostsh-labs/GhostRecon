package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"ghost/db"
	"ghost/intake"
)

// The gated HTTP tool. GHOST — not the model — decides what actually gets sent, and
// enforces these hard controls on every request:
//   - program exclusions win; a host must match both a program inclusion and a saved task target;
//   - no credentials in the URL (the model must not be able to make GHOST send logins);
//   - it must not resolve to a non-routable/internal/special-purpose address — checked
//     at the ACTUAL dial IP, so DNS rebinding cannot slip past;
//   - per-host and global rate limits that honor cancellation;
//   - GET only, redirects returned not followed, body capped (with truncation flagged).

const (
	fetchTimeout = 15 * time.Second
	dialTimeout  = 10 * time.Second
	userAgent    = "GHOST-bbh/0.1 (authorized bug-bounty testing)"
)

// FetchLimits bounds live traffic. The defaults are conservative, and SetFetchLimits
// refuses anything outside hard ceilings, so no flag or config can make GHOST burst a
// target. A host slot is spaced 1/HostRPS apart plus a random 0..Jitter delay; all hosts
// together are spaced 1/GlobalRPS apart; at most MaxBody response bytes are read.
type FetchLimits struct {
	HostRPS   float64
	GlobalRPS float64
	Jitter    time.Duration
	MaxBody   int
}

// DefaultFetchLimits: one request every 2 s per host (+0–500 ms jitter), at most two per
// second overall, 256 KiB per response body.
var DefaultFetchLimits = FetchLimits{HostRPS: 0.5, GlobalRPS: 2, Jitter: 500 * time.Millisecond, MaxBody: 256 << 10}

// Hard ceilings for SetFetchLimits.
const (
	MaxHostRPS     = 2.0
	MaxGlobalRPS   = 5.0
	MaxFetchJitter = 5 * time.Second
	MinBodyCap     = 4 << 10
	MaxBodyCap     = 2 << 20
)

var limits = DefaultFetchLimits // guarded by rlMu

// SetFetchLimits installs live-traffic limits, or returns an error and changes nothing
// when any value is outside the allowed range.
func SetFetchLimits(l FetchLimits) error {
	switch {
	case !(l.HostRPS > 0 && l.HostRPS <= MaxHostRPS):
		return fmt.Errorf("per-host rate must be in (0, %g] requests/second, got %g", MaxHostRPS, l.HostRPS)
	case !(l.GlobalRPS > 0 && l.GlobalRPS <= MaxGlobalRPS):
		return fmt.Errorf("global rate must be in (0, %g] requests/second, got %g", MaxGlobalRPS, l.GlobalRPS)
	case l.GlobalRPS < l.HostRPS:
		return fmt.Errorf("global rate %g is below the per-host rate %g", l.GlobalRPS, l.HostRPS)
	case l.Jitter < 0 || l.Jitter > MaxFetchJitter:
		return fmt.Errorf("jitter must be in [0, %s], got %s", MaxFetchJitter, l.Jitter)
	case l.MaxBody < MinBodyCap || l.MaxBody > MaxBodyCap:
		return fmt.Errorf("response body cap must be in [%d, %d] bytes, got %d", MinBodyCap, MaxBodyCap, l.MaxBody)
	}
	rlMu.Lock()
	limits = l
	rlMu.Unlock()
	return nil
}

// CurrentFetchLimits returns the limits in force.
func CurrentFetchLimits() FetchLimits {
	rlMu.Lock()
	defer rlMu.Unlock()
	return limits
}

func interval(rps float64) time.Duration { return time.Duration(float64(time.Second) / rps) }

// Scope carries the program and task boundaries for a single iteration.
type Scope struct {
	In          []string
	Out         []string
	TaskTargets []db.TaskTarget
	// Headers are the program's researcher-identification headers, added to every
	// request GatedGet sends for this program. They never affect the scope decision.
	Headers []db.Header
}

// Allows reports host membership only; CheckURL also applies request safety checks.
func (s Scope) Allows(host string) bool {
	return s.checkHost(host) == nil
}

func (s Scope) checkHost(host string) error {
	addr, _ := netip.ParseAddr(host)
	// Only host-level exclusions exclude a whole host; an exclusion with a path is
	// applied per request by checkPath (scopepath.go). Inclusions with a path still make
	// their host eligible here; checkPath then restricts the path.
	hostOut, _ := splitScope(s.Out)
	hostIn, pathIn := splitScope(s.In)
	in := append(hostIn, entryHosts(pathIn)...)
	if intake.HostInScope(host, hostOut) || matchesProgramIPv6(addr, hostOut) {
		return fmt.Errorf("%w: host is explicitly out of scope: %s", ErrOutOfScope, host)
	}
	if !intake.HostInScope(host, in) || (addr.Is6() && !matchesProgramIPv6(addr, in)) {
		return fmt.Errorf("%w: host not in authorized scope: %s", ErrOutOfScope, host)
	}
	if !matchesTaskTarget(host, s.TaskTargets) {
		return fmt.Errorf("%w: host outside saved task targets: %s", ErrOutOfScope, host)
	}
	return nil
}

// The existing program matcher strips ports at the first colon. Preserve its
// denials, but never authorize IPv6 on a partial textual match or miss a
// numeric exclusion. URL entries retain the program gate's host-only meaning.
func matchesProgramIPv6(addr netip.Addr, patterns []string) bool {
	if !addr.Is6() {
		return false
	}
	for _, pattern := range patterns {
		value := strings.TrimSpace(pattern)
		if prefix, err := netip.ParsePrefix(value); err == nil {
			if prefix.Contains(addr) || prefix.Contains(addr.Unmap()) {
				return true
			}
			continue
		}
		ip, err := netip.ParseAddr(value)
		if err != nil {
			if !strings.Contains(value, "://") {
				value = "//" + value
			}
			u, err := url.Parse(value)
			if err != nil {
				continue
			}
			ip, _ = netip.ParseAddr(u.Hostname())
		}
		if ip.Unmap() == addr.Unmap() {
			return true
		}
	}
	return false
}

// A domain kind is a classification, not a grant over descendants. Only a
// literal "*." in the stored value admits descendants, and excludes the apex.
func matchesTaskTarget(host string, targets []db.TaskTarget) bool {
	host = normHost(host)
	addr, _ := netip.ParseAddr(host)
	for _, target := range targets {
		value := strings.TrimSpace(target.Value)
		switch target.Kind {
		case "root_domain", "subdomain":
			if host == "" || addr.IsValid() {
				continue
			}
			pattern := normHost(value)
			if base, wildcard := strings.CutPrefix(pattern, "*."); wildcard {
				if base != "" && strings.HasSuffix(host, "."+base) && len(host) > len(base)+1 {
					return true
				}
			} else if host == pattern {
				return true
			}
		case "ip":
			ip, err := netip.ParseAddr(value)
			if err == nil && addr == ip {
				return true
			}
		case "cidr":
			prefix, err := netip.ParsePrefix(value)
			if err == nil && prefix.Contains(addr) {
				return true
			}
		}
	}
	return false // Empty, company-only and unsupported targets grant no host access.
}

// ErrInvalidURL and ErrOutOfScope classify why CheckURL refused a URL, so callers can
// tell a malformed probe from a real scope violation.
var (
	ErrInvalidURL = errors.New("invalid or non-http(s) URL")
	ErrOutOfScope = errors.New("out of scope")
)

// CheckURL validates a probe URL against the scope without sending anything. It is the
// single pre-flight used by both the worker and GatedGet.
func CheckURL(raw string, sc Scope) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, ErrInvalidURL
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: URL must not carry credentials (userinfo)", ErrInvalidURL)
	}
	host := strings.ToLower(u.Hostname())
	if err := sc.checkHost(host); err != nil {
		return nil, err
	}
	if err := sc.checkPath(host, u); err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil && isBadIP(ip) {
		return nil, fmt.Errorf("%w: host is a non-routable/internal address", ErrOutOfScope)
	}
	return u, nil
}

// FetchResult is one gated GET's receipt (the evidence of what was actually sent/seen).
type FetchResult struct {
	URL       string
	Status    int
	Headers   http.Header
	Body      string
	Truncated bool   // body was cut at BodyCap
	BodyCap   int    // response body cap in force for this request
	BodyBytes int    // body bytes read (at most BodyCap)
	// BodySHA256 is the hex SHA-256 of the body bytes read; empty when no response.
	BodySHA256 string
	// SentURL is the normalized URL actually requested (after CheckURL).
	SentURL string
	// RequestHeaders lists the request headers sent, researcher header values masked.
	RequestHeaders string
	ReadErr   string // body read failed part-way (timeout/reset); Body is partial
	Err       string // request never produced a response
}

// OK reports whether the request produced a response (a real observation).
func (r FetchResult) OK() bool { return r.Err == "" }

var (
	rlMu     sync.Mutex
	rlLast   = map[string]time.Time{}
	rlGlobal time.Time
)

func normHost(h string) string { return strings.ToLower(strings.TrimRight(strings.TrimSpace(h), ".")) }

// rateLimit reserves the next send slot for host (FetchLimits: per-host spacing plus
// jitter, and a global spacing) and waits for it, returning early if ctx ends.
func rateLimit(ctx context.Context, host string) error {
	key := normHost(host)
	rlMu.Lock()
	at := time.Now()
	hostGap := interval(limits.HostRPS)
	if limits.Jitter > 0 {
		hostGap += time.Duration(mrand.Int64N(int64(limits.Jitter) + 1))
	}
	if t := rlLast[key].Add(hostGap); t.After(at) {
		at = t
	}
	if t := rlGlobal.Add(interval(limits.GlobalRPS)); t.After(at) {
		at = t
	}
	rlLast[key] = at
	rlGlobal = at
	rlMu.Unlock()

	wait := time.Until(at)
	if wait <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// blockedPrefixes are special-purpose ranges that must never be dialed. The net.IP
// predicates alone miss several (CGNAT/100.64.0.0/10 — which holds Alibaba's metadata
// service and Tailscale peers — benchmarking, reserved, NAT64, ULA, ...).
var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"255.255.255.255/32",
		"::/96", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32",
		"2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "ff00::/8",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// isBadIP reports whether an IP must never be dialed. IPv4-mapped IPv6 is unwrapped
// first so ::ffff:127.0.0.1 is judged as 127.0.0.1.
func isBadIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// hostOf returns the lowercased hostname of a URL ("" if unparseable).
func hostOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// GatedGet performs one authorized, read-only GET. It never returns an error value;
// every outcome is a FetchResult receipt so the caller always has evidence of what
// was (not) sent.
func GatedGet(ctx context.Context, rawurl string, sc Scope) FetchResult {
	res := FetchResult{URL: rawurl}
	u, err := CheckURL(rawurl, sc)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	res.SentURL = u.String()
	if err := rateLimit(ctx, u.Hostname()); err != nil {
		res.Err = "cancelled while waiting for rate limit: " + err.Error()
		return res
	}
	bodyCap := CurrentFetchLimits().MaxBody
	res.BodyCap = bodyCap

	dialer := &net.Dialer{
		Timeout: dialTimeout,
		Control: func(network, address string, c syscall.RawConn) error {
			h, _, _ := net.SplitHostPort(address)
			if isBadIP(net.ParseIP(h)) {
				return fmt.Errorf("blocked connection to non-routable address %s", address)
			}
			return nil
		},
	}
	client := &http.Client{
		Timeout:       fetchTimeout,
		Transport:     &http.Transport{Proxy: nil, DialContext: dialer.DialContext, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := newGatedRequest(ctx, u, sc)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	res.RequestHeaders = maskedRequestHeaders(req.Header, sc.Headers)
	resp, err := client.Do(req)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()
	res.Status = resp.StatusCode
	res.Headers = resp.Header.Clone()
	body, truncated, rerr := readCapped(resp.Body, bodyCap)
	res.Truncated = truncated
	if rerr != nil {
		res.ReadErr = rerr.Error()
	}
	sum := sha256.Sum256(body)
	res.BodySHA256, res.BodyBytes = hex.EncodeToString(sum[:]), len(body)
	res.Body = cleanText(string(body))
	return res
}

// readCapped reads at most bodyCap bytes (one more is read only to detect truncation and
// is discarded), so an oversized response never lands in memory or storage.
func readCapped(r io.Reader, bodyCap int) (body []byte, truncated bool, err error) {
	body, err = io.ReadAll(io.LimitReader(r, int64(bodyCap)+1))
	if len(body) > bodyCap {
		body, truncated = body[:bodyCap], true
	}
	return body, truncated, err
}

// ResearcherMask replaces a researcher header value wherever it is stored outside the
// request itself (exchange records, transcripts).
const ResearcherMask = "[researcher header value masked]"

// maskedRequestHeaders renders the sent request headers, one per line and sorted, with
// the program's researcher header values masked.
func maskedRequestHeaders(h http.Header, researcher []db.Header) string {
	masked := map[string]bool{}
	for _, x := range researcher {
		masked[http.CanonicalHeaderKey(x.Name)] = true
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		for _, v := range h[k] {
			if masked[k] {
				v = ResearcherMask
			}
			b.WriteString(k + ": " + v + "\n")
		}
	}
	return b.String()
}

// newGatedRequest builds the GET for a URL that CheckURL already approved. The
// program's headers are added after GHOST's defaults (so a program may require its own
// User-Agent), but they are applied to an already-fixed method and URL: no header can
// change the scope decision. Headers are re-validated here as a last line of defense;
// an unacceptable one fails the request rather than being silently dropped. Program
// headers identify the researcher; they must never carry credentials that would act as
// an account other than the operator's own (intake.ValidateHeader refuses those).
func newGatedRequest(ctx context.Context, u *url.URL, sc Scope) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")
	for _, h := range sc.Headers {
		if err := intake.ValidateHeader(h); err != nil {
			return nil, fmt.Errorf("program header refused: %w", err)
		}
		req.Header.Set(h.Name, h.Value)
	}
	return req, nil
}

// cleanText makes arbitrary response bytes safe to store in a Postgres text column
// (no NUL bytes, valid UTF-8).
func cleanText(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "�")
}

// headerLines renders every response header, one value per line, sorted by name. All
// headers are kept (security headers, every Set-Cookie) so an analyst never mistakes a
// dropped header for a missing one.
func headerLines(h http.Header) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		for _, v := range h[k] {
			if len(v) > 1000 {
				v = cutUTF8(v, 1000) + "…"
			}
			out = append(out, k+": "+cleanText(v))
		}
	}
	return out
}

// responseText is the full observable text of a response (headers + body), the haystack
// a finding's evidence excerpt must be found in.
func responseText(r FetchResult) string {
	return strings.Join(headerLines(r.Headers), "\n") + "\n\n" + r.Body
}

// Receipt renders one result as a compact, storable record of what GHOST sent and saw.
func Receipt(r FetchResult, bodyCap int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "GET %s\n", r.URL)
	if r.Err != "" {
		fmt.Fprintf(&b, "ERROR: %s\n", r.Err)
		return b.String()
	}
	fmt.Fprintf(&b, "Status: %d\n", r.Status)
	for _, l := range headerLines(r.Headers) {
		b.WriteString(l + "\n")
	}
	body := r.Body
	if bodyCap > 0 && len(body) > bodyCap {
		body = cutUTF8(body, bodyCap) + "…(truncated)"
	}
	if r.Truncated {
		fmt.Fprintf(&b, "[BODY TRUNCATED at %d bytes]\n", r.BodyCap)
	}
	if r.ReadErr != "" {
		fmt.Fprintf(&b, "[BODY READ ERROR — body is partial: %s]\n", r.ReadErr)
	}
	fmt.Fprintf(&b, "\nBody:\n%s\n", body)
	return b.String()
}
