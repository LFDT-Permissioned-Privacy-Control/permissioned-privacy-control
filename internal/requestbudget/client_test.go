package requestbudget

import (
	"context"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClientKeyTrustsForwardedForOnlyFromTrustedProxies(t *testing.T) {
	trusted, err := ParseTrustedProxies([]string{"10.0.0.0/8", "192.0.2.7", "2001:db8:ffff::7"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, remote string
		forwarded    []string
		want         string
	}{
		{"no proxies configured uses the peer", "198.51.100.4:5000", []string{"203.0.113.9"}, "198.51.100.4"},
		{"untrusted peer cannot choose its key", "198.51.100.4:5000", []string{"203.0.113.9"}, "198.51.100.4"},
		{"trusted proxy names its client", "10.1.2.3:443", []string{"203.0.113.9"}, "203.0.113.9"},
		{"the right-most untrusted hop is the client", "10.1.2.3:443", []string{"203.0.113.66, 203.0.113.9, 192.0.2.7"}, "203.0.113.9"},
		{"several header lines read in order", "10.1.2.3:443", []string{"203.0.113.66", "203.0.113.9", "10.9.9.9"}, "203.0.113.9"},
		{"a client cannot prepend a key past an untrusted hop", "10.1.2.3:443", []string{"1.1.1.1, 203.0.113.9"}, "203.0.113.9"},
		{"malformed entry stops at the last trusted hop", "10.1.2.3:443", []string{"203.0.113.9, garbage"}, "10.1.2.3"},
		{"missing header keys on the proxy", "10.1.2.3:443", nil, "10.1.2.3"},
		{"only trusted hops keys on the farthest proxy", "10.1.2.3:443", []string{"10.4.4.4, 192.0.2.7"}, "10.4.4.4"},
		{"mapped and zoned forms are normalized", "[::ffff:10.1.2.3]:443", []string{"::ffff:203.0.113.9"}, "203.0.113.9"},
		{"unparseable peer shares one bucket", "unix", []string{"203.0.113.9"}, ""},
		{"an entry with a port names its client", "10.1.2.3:443", []string{"203.0.113.9:51234"}, "203.0.113.9"},
		{"a bracketed IPv6 entry with a port names its client", "10.1.2.3:443", []string{"[2001:db8::1]:443"}, "2001:db8::/64"},
		{"a trusted hop with a port is skipped", "10.1.2.3:443", []string{"203.0.113.9, 10.4.4.4:8080"}, "203.0.113.9"},
		{"a malformed entry with a port still stops the walk", "10.1.2.3:443", []string{"203.0.113.9, 999.1.1.1:80"}, "10.1.2.3"},
		{"an IPv6 client keys on its /64", "10.1.2.3:443", []string{"2001:db8:1:2:aaaa::1"}, "2001:db8:1:2::/64"},
		{"an untrusted IPv6 peer keys on its /64", "[2001:db8:1:2::5]:443", []string{"203.0.113.9"}, "2001:db8:1:2::/64"},
		{"trust is checked on the full IPv6 address", "[2001:db8:ffff::8]:443", []string{"203.0.113.9"}, "2001:db8:ffff::/64"},
		{"a trusted IPv6 proxy names its client", "[2001:db8:ffff::7]:443", []string{"203.0.113.9"}, "203.0.113.9"},
	} {
		t.Run(c.name, func(t *testing.T) {
			proxies := trusted
			if c.name == "no proxies configured uses the peer" {
				proxies = nil
			}
			if got := ClientKey(c.remote, c.forwarded, proxies); got != c.want {
				t.Fatalf("ClientKey = %q, want %q", got, c.want)
			}
		})
	}
}

func TestClientTravelsWithTheRequest(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.4:5000"
	if got := Client(r); got != "198.51.100.4" {
		t.Fatalf("without a resolved key Client = %q, want the peer", got)
	}
	r = r.WithContext(WithClient(context.Background(), "203.0.113.9"))
	if got := Client(r); got != "203.0.113.9" {
		t.Fatalf("Client = %q, want the resolved key", got)
	}
	r = httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "[2001:db8:1:2::9]:5000"
	if got := Client(r); got != "2001:db8:1:2::/64" {
		t.Fatalf("an IPv6 peer's Client = %q, want its /64", got)
	}
}

func TestNormalizeAcceptsPeersAddressesAndKeys(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.1:1234":          "192.0.2.1",
		"[::ffff:192.0.2.1]:2345": "192.0.2.1",
		"::ffff:203.0.113.1":      "203.0.113.1",
		"203.0.113.1":             "203.0.113.1",
		"[2001:db8::1]:443":       "2001:db8::/64",
		"2001:db8::1":             "2001:db8::/64",
		"2001:db8::/64":           "2001:db8::/64",
		"2001:db8::/48":           "",
		"10.0.0.0/8":              "",
		"garbage":                 "",
		"":                        "",
	} {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseTrustedProxiesIsClosed(t *testing.T) {
	got, err := ParseTrustedProxies([]string{"10.0.0.0/8", "2001:db8::/32", "192.0.2.7"})
	if err != nil || len(got) != 3 || got[2] != netip.MustParsePrefix("192.0.2.7/32") {
		t.Fatalf("valid list = %v, %v", got, err)
	}
	many := make([]string, MaxTrustedProxies+1)
	for i := range many {
		many[i] = netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String()
	}
	for name, list := range map[string][]string{
		"empty":            {},
		"blank":            {""},
		"not an address":   {"proxy.internal"},
		"host bits set":    {"10.0.0.1/8"},
		"duplicate":        {"10.0.0.0/8", "10.0.0.0/8"},
		"duplicate as ip":  {"192.0.2.7", "192.0.2.7/32"},
		"zone":             {"fe80::1%eth0"},
		"too many entries": many,
	} {
		if _, err := ParseTrustedProxies(list); err == nil {
			t.Errorf("%s: accepted %v", name, list)
		}
	}
}
