package server

import (
	"net/http"
	"net/netip"
	"testing"
	"time"
)

func TestClientIP(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")}
	for _, tc := range []struct {
		name, peer string
		xff        []string
		want       string
	}{
		{"untrusted peer, header ignored", "203.0.113.9:4000", []string{"198.51.100.1"}, "203.0.113.9"},
		{"trusted peer, no header", "10.0.0.1:4000", nil, "10.0.0.1"},
		{"trusted peer", "10.0.0.1:4000", []string{"198.51.100.1"}, "198.51.100.1"},
		{"rightmost untrusted wins", "10.0.0.1:4000", []string{"192.0.2.7, 198.51.100.1"}, "198.51.100.1"},
		{"trusted hops are skipped", "10.0.0.1:4000", []string{"198.51.100.1, 10.0.0.2, 10.0.0.3"}, "198.51.100.1"},
		{"two header lines", "10.0.0.1:4000", []string{"192.0.2.7", "198.51.100.1, 10.0.0.2"}, "198.51.100.1"},
		{"all trusted", "10.0.0.1:4000", []string{"10.0.0.5, 10.0.0.2"}, "10.0.0.5"},
		{"bad entry: the last trusted hop", "10.0.0.1:4000", []string{"198.51.100.1, garbage, 10.0.0.2"}, "10.0.0.2"},
		{"IPv6 proxy", "[fd00::1]:4000", []string{"2001:db8::5"}, "2001:db8::5"},
		{"IPv4-mapped peer", "[::ffff:203.0.113.9]:4000", nil, "203.0.113.9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Request{RemoteAddr: tc.peer, Header: http.Header{}}
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := clientIP(r, trusted); got.String() != tc.want {
				t.Fatalf("clientIP = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestRateLimitWindows(t *testing.T) {
	var l rateLimit
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	t0 := time.Unix(1_800_000_000, 0)
	for i := range startsInMinute {
		if !l.allow(a, t0.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("start %d refused", i)
		}
	}
	if l.allow(a, t0.Add(30*time.Second)) {
		t.Fatal("start 11 in one minute allowed")
	}
	if !l.allow(b, t0.Add(30*time.Second)) {
		t.Fatal("another address refused")
	}
	// The minute window slides: the first start leaves it at t0 + 60 s.
	if !l.allow(a, t0.Add(60*time.Second)) {
		t.Fatal("start after the first left the minute refused")
	}
	if l.allow(a, t0.Add(60*time.Second)) {
		t.Fatal("a refused start counted as free")
	}
	// Addresses with no start in the last hour are forgotten.
	l.allow(b, t0.Add(3*time.Hour))
	if _, ok := l.starts[a]; ok {
		t.Fatal("an address with no start in the last hour is kept")
	}
}
