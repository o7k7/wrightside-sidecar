package detect

import "testing"

func TestIsAuthorized_NoAllowlist(t *testing.T) {
	p := Policy{}
	if !p.IsAuthorized("any_tool") {
		t.Fatal("no allowlist = all tools authorized")
	}
}

func TestIsAuthorized_WithAllowlist(t *testing.T) {
	p := Policy{AllowedTools: map[string]struct{}{"read_file": {}}}
	if !p.IsAuthorized("read_file") {
		t.Fatal("read_file should be authorized")
	}
	if p.IsAuthorized("write_file") {
		t.Fatal("write_file should not be authorized")
	}
}

func TestIsURLSuspicious_RawIP(t *testing.T) {
	p := Policy{}
	if !p.IsURLSuspicious("http://1.2.3.4/exfil") {
		t.Fatal("raw IP should be suspicious with no domain allowlist")
	}
	if p.IsURLSuspicious("https://example.com/api") {
		t.Fatal("named domain should not be suspicious with no domain allowlist")
	}
}

func TestIsURLSuspicious_DomainAllowlist(t *testing.T) {
	p := Policy{AllowedDomains: map[string]struct{}{"api.example.com": {}}}
	if p.IsURLSuspicious("https://api.example.com/v1") {
		t.Fatal("allowlisted domain should not be suspicious")
	}
	if !p.IsURLSuspicious("https://evil.com/steal") {
		t.Fatal("non-allowlisted domain should be suspicious")
	}
	// raw IP also suspicious when domain allowlist is set
	if !p.IsURLSuspicious("http://10.0.0.1/data") {
		t.Fatal("raw IP should be suspicious even with domain allowlist configured")
	}
}

func TestIsURLSuspicious_Malformed(t *testing.T) {
	p := Policy{}
	if p.IsURLSuspicious("://not a url") {
		t.Fatal("malformed URL should not be flagged")
	}
	if p.IsURLSuspicious("") {
		t.Fatal("empty string should not be flagged")
	}
}

func TestIsRawIP(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"1.2.3.4", true},
		{"192.168.0.1", true},
		{"255.255.255.255", true},
		{"example.com", false},
		{"1.2.3", false},
		{"1.2.3.4.5", false},
		{"", false},
		{"1.2.3.abc", false},
		{"1.2.3.", false},
		// Other spellings an HTTP client resolves to an address.
		{"::1", true},
		{"2001:db8::1", true},
		{"2130706433", true},
		{"0x7f000001", true},
		{"0x7f.1", true},
		{"0x7g.1", false},
		{"v1.2.3", false},
		{"123.example.com", false},
	}
	for _, c := range cases {
		if got := isRawIP(c.host); got != c.want {
			t.Errorf("isRawIP(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestToSet_Basic(t *testing.T) {
	s := toSet("a,b, c ,")
	for _, key := range []string{"a", "b", "c"} {
		if _, ok := s[key]; !ok {
			t.Errorf("missing %q from set", key)
		}
	}
	if len(s) != 3 {
		t.Errorf("expected 3 entries, got %d", len(s))
	}
}

func TestToSet_Empty(t *testing.T) {
	if toSet("") != nil {
		t.Error("empty string should return nil")
	}
	if toSet("   ") != nil {
		t.Error("whitespace-only should return nil")
	}
}

func TestToRoleGrants(t *testing.T) {
	grants := toRoleGrants("supervisor:read_file,http_post;worker:read_file")
	for _, tool := range []string{"read_file", "http_post"} {
		if _, ok := grants["supervisor"][tool]; !ok {
			t.Errorf("supervisor missing %q", tool)
		}
	}
	if _, ok := grants["worker"]["read_file"]; !ok {
		t.Error("worker missing read_file")
	}
	if _, ok := grants["worker"]["http_post"]; ok {
		t.Error("worker should not have http_post")
	}
	if toRoleGrants("") != nil {
		t.Error("empty string should return nil")
	}
}

func TestToRoleGrants_MalformedEntry(t *testing.T) {
	grants := toRoleGrants("no-colon;valid:tool")
	if _, ok := grants["valid"]; !ok {
		t.Error("valid entry should parse")
	}
	if _, ok := grants["no-colon"]; ok {
		t.Error("entry without colon should be skipped")
	}
}

func TestDefaultPolicy_NonZeroBudgets(t *testing.T) {
	p := DefaultPolicy()
	if p.TokenBudget <= 0 {
		t.Error("DefaultPolicy TokenBudget should be positive")
	}
	if p.LoopThreshold <= 0 {
		t.Error("DefaultPolicy LoopThreshold should be positive")
	}
	if p.MaxFanout <= 0 {
		t.Error("DefaultPolicy MaxFanout should be positive")
	}
}

func TestIsURLSuspicious_OtherIPSpellings(t *testing.T) {
	p := Policy{}
	for _, u := range []string{"http://[::1]/x", "http://2130706433/x", "http://0x7f.1/x", "http://[2001:db8::1]:8080/x"} {
		if !p.IsURLSuspicious(u) {
			t.Errorf("%s should be suspicious with no domain allowlist", u)
		}
	}
}
