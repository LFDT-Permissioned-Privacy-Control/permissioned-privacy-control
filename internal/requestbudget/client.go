package requestbudget

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
)

// MaxTrustedProxies bounds the configured trusted proxy list.
const MaxTrustedProxies = 64

var errProxies = errors.New("trusted proxies must be 1-64 distinct IP addresses or canonical CIDR prefixes")

// ParseTrustedProxies validates a configured trusted proxy list. Each entry is
// an IP address or a canonical CIDR prefix; zones, host bits and duplicates
// are refused.
func ParseTrustedProxies(values []string) ([]netip.Prefix, error) {
	if len(values) == 0 || len(values) > MaxTrustedProxies {
		return nil, errProxies
	}
	out := make([]netip.Prefix, 0, len(values))
	seen := map[netip.Prefix]bool{}
	for _, v := range values {
		var p netip.Prefix
		if strings.Contains(v, "/") {
			parsed, err := netip.ParsePrefix(v)
			if err != nil || parsed.Masked() != parsed {
				return nil, errProxies
			}
			p = parsed
		} else {
			a, err := netip.ParseAddr(v)
			if err != nil || a.Zone() != "" {
				return nil, errProxies
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.Bits() < 0 || seen[p] {
			return nil, errProxies
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}

// ClientKey is the admission key for a request. It is the TCP peer unless the
// peer is a trusted proxy; then it is the right-most X-Forwarded-For address
// that is not itself a trusted proxy. Walking stops at a malformed entry, so
// the key never comes from text an untrusted hop could have written.
// Unparseable peers share one bucket ("").
func ClientKey(remote string, forwardedFor []string, trusted []netip.Prefix) string {
	peer := Peer(remote)
	if peer == "" || len(trusted) == 0 {
		return peer
	}
	client := netip.MustParseAddr(peer)
	if !inPrefixes(client, trusted) {
		return peer
	}
	var hops []string
	for _, line := range forwardedFor {
		hops = append(hops, strings.Split(line, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		client = a.Unmap().WithZone("")
		if !inPrefixes(client, trusted) {
			break
		}
	}
	return client.String()
}

func inPrefixes(a netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

type clientKey struct{}

// WithClient records the resolved admission key for handlers further in.
func WithClient(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, clientKey{}, key)
}

// Client is the admission key resolved at the server edge, or the TCP peer
// when none was recorded.
func Client(r *http.Request) string {
	if key, ok := r.Context().Value(clientKey{}).(string); ok {
		return key
	}
	return Peer(r.RemoteAddr)
}
