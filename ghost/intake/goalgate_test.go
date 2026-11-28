package intake

import "testing"

func TestCheckGoalTarget(t *testing.T) {
	cases := []struct {
		name string
		goal string
		ok   bool
	}{
		{"targetless opt-out", "[targetless] review the provided source archive for authz flaws and report any gaps found here", true},
		{"too short", "find bugs in app.example.com", false},
		{"url", "Test https://app.example.com/login for broken authentication and session handling, report reproducible issues", true},
		{"domain", "Assess the host app.example.com for IDOR and access-control gaps across its API, with reproducible evidence", true},
		{"ipv4", "Assess the service at 198.51.100.10:8443 for authentication weaknesses and report any reproducible finding here", true},
		{"localhost", "Assess the local service at localhost:3000 for access-control gaps and report reproducible issues with evidence", true},
		{"no target", "Please look around carefully and thoroughly for any kind of security weakness and then tell me whatever you find", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckGoalTarget(c.goal)
			if (err == nil) != c.ok {
				t.Fatalf("CheckGoalTarget ok=%v, want %v (err=%v)", err == nil, c.ok, err)
			}
		})
	}
}

func TestHostInScope(t *testing.T) {
	scope := []string{"example.com", "*.example.com"}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"app.example.com", true},
		{"a.b.example.com", true},
		{"https://App.Example.com:8443/x", true},
		{"notexample.com", false},
		{"example.com.evil.com", false},
		{"evil.com", false},
	}
	for _, c := range cases {
		if got := HostInScope(c.host, scope); got != c.want {
			t.Errorf("HostInScope(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

// Scope entries are entered by hand: exclusions arrive as URLs and CIDRs as often as bare
// hosts. An entry in a form the matcher does not understand would silently never match.
func TestHostInScopeEntryForms(t *testing.T) {
	entries := []string{
		"https://blog.example.com/",     // URL form
		"HTTP://Admin.Example.com:8443", // URL form, mixed case, port
		"198.51.100.0/24",               // CIDR
		"*.corp.example.com",            // wildcard
		"bare.example.com.",             // trailing dot
	}
	for host, want := range map[string]bool{
		"blog.example.com":      true,
		"admin.example.com":     true,
		"198.51.100.77":         true,
		"198.51.101.1":          false, // outside the /24
		"x.corp.example.com":    true,
		"corp.example.com":      true,
		"bare.example.com":      true,
		"other.example.com":     false,
		"blog.example.com.evil": false,
	} {
		if got := HostInScope(host, entries); got != want {
			t.Errorf("HostInScope(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestCheckInScope(t *testing.T) {
	scope := []string{"*.example.com"}
	if _, err := CheckInScope("Assess https://app.example.com/login for broken access control and report reproducible evidence here", scope); err != nil {
		t.Errorf("in-scope goal rejected: %v", err)
	}
	if _, err := CheckInScope("Assess https://app.evil.com/login for broken access control and report reproducible evidence here", scope); err == nil {
		t.Error("out-of-scope goal accepted")
	}
	if _, err := CheckInScope("[targetless] review the archive", scope); err != nil {
		t.Errorf("targetless goal rejected: %v", err)
	}
	if _, err := CheckInScope("Assess https://app.example.com/ for bugs here now please", nil); err == nil {
		t.Error("empty scope accepted")
	}
}
