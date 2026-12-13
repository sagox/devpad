package tools

import (
	"testing"
	"time"
)

func TestParseURL(t *testing.T) {
	raw := "https://user@api.example.com:8443/v1/items?z=last&a=first&a=second&flag&q=hello+world#section-2"
	res, err := ParseURL(raw)
	if err != nil {
		t.Fatalf("ParseURL error: %v", err)
	}
	if res.Scheme != "https" || res.Host != "api.example.com" || res.Port != "8443" {
		t.Fatalf("unexpected host/port/scheme: %+v", res)
	}
	if res.Path != "/v1/items" || res.Fragment != "section-2" {
		t.Fatalf("unexpected path/fragment: %+v", res)
	}
	wantParams := []URLParam{
		{Key: "z", Value: "last"},
		{Key: "a", Value: "first"},
		{Key: "a", Value: "second"},
		{Key: "flag", Value: ""},
		{Key: "q", Value: "hello world"},
	}
	if len(res.Params) != len(wantParams) {
		t.Fatalf("params len = %d, want %d (%+v)", len(res.Params), len(wantParams), res.Params)
	}
	for i, w := range wantParams {
		if res.Params[i] != w {
			t.Fatalf("param[%d] = %+v, want %+v", i, res.Params[i], w)
		}
	}

	// IPv6 host literal with port.
	v6, err := ParseURL("http://[2001:db8::1]:9090/health")
	if err != nil {
		t.Fatalf("IPv6 ParseURL error: %v", err)
	}
	if v6.Host != "2001:db8::1" || v6.Port != "9090" {
		t.Fatalf("unexpected IPv6 host/port: %+v", v6)
	}

	if _, err := ParseURL("   "); err == nil {
		t.Fatalf("expected error for empty URL")
	}
	if _, err := ParseURL("https://example.com/?bad=%ZZ"); err == nil {
		t.Fatalf("expected error for malformed query escape")
	}
}

func TestInspectCIDR(t *testing.T) {
	t.Run("IPv4 /24 with contains check", func(t *testing.T) {
		res, err := InspectCIDR("192.168.10.42/24", "192.168.10.200")
		if err != nil {
			t.Fatalf("InspectCIDR error: %v", err)
		}
		if res.CIDR != "192.168.10.0/24" || res.IPVersion != 4 || res.Network != "192.168.10.0" {
			t.Fatalf("unexpected network summary: %+v", res)
		}
		if res.Broadcast != "192.168.10.255" || res.Netmask != "255.255.255.0" || res.Wildcard != "0.0.0.255" {
			t.Fatalf("unexpected masks/broadcast: %+v", res)
		}
		if res.FirstHost != "192.168.10.1" || res.LastHost != "192.168.10.254" {
			t.Fatalf("unexpected host range: %+v", res)
		}
		if res.TotalAddresses != "256" || res.UsableHosts != "254" || res.Scope != "private" {
			t.Fatalf("unexpected counts/scope: %+v", res)
		}
		if res.ContainsIP == nil || !*res.ContainsIP {
			t.Fatalf("expected ContainsIP=true")
		}

		outside, err := InspectCIDR("192.168.10.0/24", "192.168.11.1")
		if err != nil || outside.ContainsIP == nil || *outside.ContainsIP {
			t.Fatalf("expected ContainsIP=false, got %+v, err=%v", outside, err)
		}
	})

	t.Run("IPv4 /31 RFC 3021 point-to-point and /32", func(t *testing.T) {
		p2p, err := InspectCIDR("10.0.0.4/31", "")
		if err != nil {
			t.Fatalf("InspectCIDR /31 error: %v", err)
		}
		if p2p.TotalAddresses != "2" || p2p.UsableHosts != "2" {
			t.Fatalf("expected 2 total and 2 usable for /31, got %+v", p2p)
		}
		if p2p.FirstHost != "10.0.0.4" || p2p.LastHost != "10.0.0.5" || p2p.Broadcast != "10.0.0.5" {
			t.Fatalf("unexpected /31 hosts: %+v", p2p)
		}

		single, err := InspectCIDR("203.0.113.5/32", "")
		if err != nil {
			t.Fatalf("InspectCIDR /32 error: %v", err)
		}
		if single.TotalAddresses != "1" || single.UsableHosts != "1" || single.FirstHost != "203.0.113.5" || single.LastHost != "203.0.113.5" {
			t.Fatalf("unexpected /32 result: %+v", single)
		}
		if single.Scope != "global" {
			t.Fatalf("expected global scope, got %q", single.Scope)
		}
	})

	t.Run("IPv6 /64 exact big.Int math", func(t *testing.T) {
		v6, err := InspectCIDR("2001:db8:abcd:1::/64", "2001:db8:abcd:1::dead:beef")
		if err != nil {
			t.Fatalf("InspectCIDR IPv6 error: %v", err)
		}
		if v6.IPVersion != 6 || v6.TotalAddresses != "18446744073709551616" || v6.UsableHosts != "18446744073709551616" {
			t.Fatalf("unexpected IPv6 /64 counts: %+v", v6)
		}
		if v6.FirstHost != "2001:db8:abcd:1::" || v6.LastHost != "2001:db8:abcd:1:ffff:ffff:ffff:ffff" {
			t.Fatalf("unexpected IPv6 /64 range: %+v", v6)
		}
		if v6.Broadcast != "" || v6.Netmask != "" || v6.Wildcard != "" {
			t.Fatalf("IPv6 should omit IPv4-only fields: %+v", v6)
		}
		if v6.ContainsIP == nil || !*v6.ContainsIP {
			t.Fatalf("expected IPv6 ContainsIP=true")
		}
	})

	t.Run("scopes and error cases", func(t *testing.T) {
		cases := []struct {
			cidr  string
			scope string
		}{
			{"127.0.0.0/8", "loopback"},
			{"::1/128", "loopback"},
			{"169.254.0.0/16", "link-local"},
			{"fe80::/64", "link-local"},
			{"224.0.0.0/4", "multicast"},
			{"ff00::/8", "multicast"},
			{"0.0.0.0/32", "unspecified"},
			{"::/128", "unspecified"},
			{"0.0.0.0/0", "global"},
			{"fc00::/7", "private"},
		}
		for _, tc := range cases {
			got, err := InspectCIDR(tc.cidr, "")
			if err != nil {
				t.Fatalf("InspectCIDR(%s) error: %v", tc.cidr, err)
			}
			if got.Scope != tc.scope {
				t.Fatalf("InspectCIDR(%s) scope = %q, want %q", tc.cidr, got.Scope, tc.scope)
			}
		}

		if _, err := InspectCIDR("192.168.1.1", ""); err == nil {
			t.Fatalf("expected error for CIDR without prefix length")
		}
		if _, err := InspectCIDR("192.168.1.0/24", "not-an-ip"); err == nil {
			t.Fatalf("expected error for invalid containsIP")
		}
	})
}

func TestParseTimeAndRelative(t *testing.T) {
	now := time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC)

	t.Run("now and unix unit auto-detection", func(t *testing.T) {
		resNow, err := ParseTime("now", "UTC", now)
		if err != nil || resNow.DetectedUnit != "now" || resNow.Relative != "just now" || resNow.Unix != now.Unix() {
			t.Fatalf("unexpected now result: %+v, err=%v", resNow, err)
		}

		// Seconds (past 2h 14m)
		past := now.Add(-(2*time.Hour + 14*time.Minute))
		resSec, err := ParseTime("1749980760", "UTC", now)
		if err != nil {
			t.Fatalf("seconds parse error: %v", err)
		}
		if resSec.DetectedUnit != "seconds" || resSec.Unix != past.Unix() || resSec.Relative != "2h 14m ago" {
			t.Fatalf("unexpected seconds result: %+v", resSec)
		}

		// Negative pre-1970 timestamp
		resNeg, err := ParseTime("-86400", "UTC", now)
		if err != nil || resNeg.DetectedUnit != "seconds" || resNeg.UTC != "1969-12-31T00:00:00Z" {
			t.Fatalf("unexpected negative unix result: %+v, err=%v", resNeg, err)
		}

		// Milliseconds (future 5d 3h)
		resMS, err := ParseTime("1750431600123", "UTC", now)
		if err != nil || resMS.DetectedUnit != "milliseconds" || resMS.UnixMS != 1750431600123 || resMS.Relative != "in 5d 3h" {
			t.Fatalf("unexpected ms result: %+v, err=%v", resMS, err)
		}

		// Microseconds
		resUS, err := ParseTime("1749988800000456", "UTC", now)
		if err != nil || resUS.DetectedUnit != "microseconds" || resUS.UnixUS != 1749988800000456 {
			t.Fatalf("unexpected us result: %+v, err=%v", resUS, err)
		}

		// Nanoseconds
		resNS, err := ParseTime("1749988800000000789", "UTC", now)
		if err != nil || resNS.DetectedUnit != "nanoseconds" || resNS.UnixNS != 1749988800000000789 {
			t.Fatalf("unexpected ns result: %+v, err=%v", resNS, err)
		}
	})

	t.Run("string date layouts and timezone", func(t *testing.T) {
		r3339, err := ParseTime("2025-06-15T12:00:45Z", "America/New_York", now)
		if err != nil {
			t.Fatalf("RFC3339 error: %v", err)
		}
		if r3339.DetectedUnit != "rfc3339" || r3339.Relative != "in 45s" || r3339.Local != "2025-06-15T08:00:45-04:00" {
			t.Fatalf("unexpected RFC3339 result: %+v", r3339)
		}

		r1123, err := ParseTime("Sun, 15 Jun 2025 12:00:00 UTC", "UTC", now)
		if err != nil || r1123.DetectedUnit != "rfc1123" || r1123.Unix != now.Unix() {
			t.Fatalf("unexpected RFC1123 result: %+v, err=%v", r1123, err)
		}

		rDT, err := ParseTime("2025-06-15 08:00:00", "America/New_York", now)
		if err != nil || rDT.DetectedUnit != "datetime" || rDT.UTC != "2025-06-15T12:00:00Z" {
			t.Fatalf("unexpected datetime tz result: %+v, err=%v", rDT, err)
		}

		rDate, err := ParseTime("2025-06-15", "UTC", now)
		if err != nil || rDate.DetectedUnit != "date" || rDate.UTC != "2025-06-15T00:00:00Z" {
			t.Fatalf("unexpected date result: %+v, err=%v", rDate, err)
		}
	})

	t.Run("errors", func(t *testing.T) {
		if _, err := ParseTime("now", "Mars/Olympus_Mons", now); err == nil {
			t.Fatalf("expected error for invalid timezone")
		}
		if _, err := ParseTime("not-a-timestamp", "UTC", now); err == nil {
			t.Fatalf("expected error for unrecognized time")
		}
	})
}

func TestRunRegex(t *testing.T) {
	res, err := RunRegex(`(?P<key>[a-z]+)=(?P<val>\d+)(?:-(?P<opt>[a-z]+))?`, "a=10 b=20-ok", "$key:$val", true)
	if err != nil {
		t.Fatalf("RunRegex error: %v", err)
	}
	if !res.Valid || res.MatchCount != 2 {
		t.Fatalf("unexpected regex match summary: %+v", res)
	}
	if res.Matches[0].Full != "a=10" || res.Matches[0].Start != 0 || res.Matches[0].End != 4 {
		t.Fatalf("unexpected match[0]: %+v", res.Matches[0])
	}
	if len(res.Matches[0].Groups) != 3 || res.Matches[0].Groups[0].Name != "key" || res.Matches[0].Groups[0].Value != "a" || res.Matches[0].Groups[2].Value != "" {
		t.Fatalf("unexpected groups[0]: %+v", res.Matches[0].Groups)
	}
	if res.Matches[1].Groups[2].Name != "opt" || res.Matches[1].Groups[2].Value != "ok" {
		t.Fatalf("unexpected groups[1]: %+v", res.Matches[1].Groups)
	}
	if res.Replaced != "a:10 b:20" {
		t.Fatalf("Replaced = %q, want %q", res.Replaced, "a:10 b:20")
	}

	noMatch, err := RunRegex(`zzz`, "hello", "x", false)
	if err != nil || !noMatch.Valid || noMatch.MatchCount != 0 || noMatch.Matches == nil || noMatch.Replaced != "" {
		t.Fatalf("unexpected zero-match result: %+v, err=%v", noMatch, err)
	}

	if _, err := RunRegex(`[unclosed`, "hello", "", false); err == nil {
		t.Fatalf("expected error for invalid regex")
	}
}

func TestTransformText(t *testing.T) {
	t.Run("acronym and delimiter case splitting", func(t *testing.T) {
		cases := []struct {
			input string
			op    string
			want  string
		}{
			{"HTTPServerURL", "snake", "http_server_url"},
			{"HTTPServerError", "snake", "http_server_error"},
			{"HTTPServerURL", "kebab", "http-server-url"},
			{"HTTPServerURL", "camel", "httpServerUrl"},
			{"HTTPServerURL", "pascal", "HttpServerUrl"},
			{"HTTPServerURL", "screaming", "HTTP_SERVER_URL"},
			{"snake_case_name", "camel", "snakeCaseName"},
			{"kebab-case-name", "pascal", "KebabCaseName"},
			{"hello world.v2", "snake", "hello_world_v2"},
			{"v2Beta1", "snake", "v2_beta1"},
		}
		for _, tc := range cases {
			res, err := TransformText(tc.input, tc.op)
			if err != nil {
				t.Fatalf("TransformText(%q, %q) error: %v", tc.input, tc.op, err)
			}
			if res.Output != tc.want {
				t.Fatalf("TransformText(%q, %q) = %q, want %q", tc.input, tc.op, res.Output, tc.want)
			}
		}
	})

	t.Run("stats, line ops, reverse, and errors", func(t *testing.T) {
		st, err := TransformText("héllo\nworld", "stats")
		if err != nil {
			t.Fatalf("stats error: %v", err)
		}
		if st.Stats.Bytes != 12 || st.Stats.Chars != 11 || st.Stats.Words != 2 || st.Stats.Lines != 2 {
			t.Fatalf("unexpected stats: %+v", st.Stats)
		}

		deduped, err := TransformText("b\na\nb\nc\na", "dedupe")
		if err != nil || deduped.Output != "b\na\nc" {
			t.Fatalf("dedupe got %+v, err=%v", deduped, err)
		}

		sorted, err := TransformText("c\na\nb", "sort")
		if err != nil || sorted.Output != "a\nb\nc" {
			t.Fatalf("sort got %+v, err=%v", sorted, err)
		}

		rev, err := TransformText("a界b", "reverse")
		if err != nil || rev.Output != "b界a" {
			t.Fatalf("reverse got %+v, err=%v", rev, err)
		}

		trimmed, err := TransformText("  hello  \n", "trim")
		if err != nil || trimmed.Output != "hello" {
			t.Fatalf("trim got %+v, err=%v", trimmed, err)
		}

		up, err := TransformText("Abc", "upper")
		if err != nil || up.Output != "ABC" {
			t.Fatalf("upper got %+v, err=%v", up, err)
		}
		low, err := TransformText("AbC", "lower")
		if err != nil || low.Output != "abc" {
			t.Fatalf("lower got %+v, err=%v", low, err)
		}
		numbered, err := TransformText("first\nsecond", "lines")
		if err != nil || numbered.Output != "1: first\n2: second" {
			t.Fatalf("lines got %+v, err=%v", numbered, err)
		}

		if _, err := TransformText("hi", "unknown"); err == nil {
			t.Fatalf("expected error for unknown text op")
		}
	})
}

func TestParseChmod(t *testing.T) {
	cases := []struct {
		input    string
		octal    string
		symbolic string
		special  string
	}{
		{"755", "0755", "rwxr-xr-x", ""},
		{"0644", "0644", "rw-r--r--", ""},
		{"4755", "4755", "rwsr-xr-x", "setuid"},
		{"2750", "2750", "rwxr-s---", "setgid"},
		{"1777", "1777", "rwxrwxrwt", "sticky"},
		{"7000", "7000", "--S--S--T", "setuid, setgid, sticky"},
		{"-rwxr-xr-x", "0755", "rwxr-xr-x", ""},
		{"drwxrwxrwt", "1777", "rwxrwxrwt", "sticky"},
		{"rwsr-sr-t", "7755", "rwsr-sr-t", "setuid, setgid, sticky"},
	}
	for _, tc := range cases {
		res, err := ParseChmod(tc.input)
		if err != nil {
			t.Fatalf("ParseChmod(%q) error: %v", tc.input, err)
		}
		if res.Octal != tc.octal || res.Symbolic != tc.symbolic || res.Special != tc.special {
			t.Fatalf("ParseChmod(%q) = %+v, want octal=%s sym=%s special=%s", tc.input, res, tc.octal, tc.symbolic, tc.special)
		}
	}

	r755, _ := ParseChmod("755")
	if r755.Owner != "read, write, execute" || r755.Group != "read, execute" || r755.Other != "read, execute" {
		t.Fatalf("unexpected descriptions: %+v", r755)
	}

	for _, bad := range []string{"", "999", "75", "12345", "xrwxr-xr-x", "rwxr-xr-q"} {
		if _, err := ParseChmod(bad); err == nil {
			t.Fatalf("expected error for invalid chmod %q", bad)
		}
	}
}

func TestLookupHTTPStatus(t *testing.T) {
	all := LookupHTTPStatus("")
	if len(all.Matches) < 40 {
		t.Fatalf("expected full HTTP status reference, got %d entries", len(all.Matches))
	}

	byExact := LookupHTTPStatus("429")
	if len(byExact.Matches) != 1 || byExact.Matches[0].Code != 429 {
		t.Fatalf("expected 429 match, got %+v", byExact.Matches)
	}

	byPrefix := LookupHTTPStatus("42")
	if len(byPrefix.Matches) < 5 {
		t.Fatalf("expected multiple 42x matches, got %+v", byPrefix.Matches)
	}

	byKeyword := LookupHTTPStatus("rate")
	found429 := false
	for _, m := range byKeyword.Matches {
		if m.Code == 429 {
			found429 = true
		}
	}
	if !found429 {
		t.Fatalf("expected keyword 'rate' to match 429, got %+v", byKeyword.Matches)
	}

	byTeapot := LookupHTTPStatus("teapot")
	if len(byTeapot.Matches) != 1 || byTeapot.Matches[0].Code != 418 {
		t.Fatalf("expected teapot to match 418, got %+v", byTeapot.Matches)
	}

	none := LookupHTTPStatus("zzzz-nonexistent")
	if none.Matches == nil || len(none.Matches) != 0 {
		t.Fatalf("expected empty non-nil slice, got %+v", none.Matches)
	}
}
