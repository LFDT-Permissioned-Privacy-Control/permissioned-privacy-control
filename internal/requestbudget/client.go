package requestbudget

import (
	"context"
	"errors"
	"net"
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
// that is not itself a trusted proxy. Entries may carry a port. Walking stops
// at a malformed entry, so the key never comes from text an untrusted hop
// could have written. Trust is checked on full addresses; the returned key is
// Key of the chosen address. Unparseable peers share one bucket ("").
func ClientKey(remote string, forwardedFor []string, trusted []netip.Prefix) string {
	client, ok := peerAddr(remote)
	if !ok {
		return ""
	}
	if len(trusted) == 0 || !inPrefixes(client, trusted) {
		return Key(client)
	}
	var hops []string
	for _, line := range forwardedFor {
		hops = append(hops, strings.Split(line, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, ok := hopAddr(hops[i])
		if !ok {
			break
		}
		client = a
		if !inPrefixes(client, trusted) {
			break
		}
	}
	return Key(client)
}

// Key is the admission key of an address: an IPv4 address itself, or the /64
// network of an IPv6 address, because one IPv6 host commonly holds a whole
// /64. Invalid addresses share one bucket ("").
func Key(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	switch {
	case !a.IsValid():
		return ""
	case a.Is4():
		return a.String()
	default:
		return netip.PrefixFrom(a, 64).Masked().String()
	}
}

// Normalize returns the admission key for a TCP peer (host:port), a bare
// address, or a key Key already produced. Anything else is "".
func Normalize(remote string) string {
	if a, ok := peerAddr(remote); ok {
		return Key(a)
	}
	if a, err := netip.ParseAddr(remote); err == nil {
		return Key(a)
	}
	if p, err := netip.ParsePrefix(remote); err == nil && p.Addr().Is6() && !p.Addr().Is4In6() && p.Bits() == 64 && p.Masked() == p {
		return Key(p.Addr())
	}
	return ""
}

// peerAddr parses a TCP peer (host:port).
func peerAddr(remote string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

// hopAddr parses one X-Forwarded-For entry: an address, or an address with a
// port (203.0.113.9:51234, [2001:db8::1]:443).
func hopAddr(entry string) (netip.Addr, bool) {
	entry = strings.TrimSpace(entry)
	a, err := netip.ParseAddr(entry)
	if err != nil {
		ap, e := netip.ParseAddrPort(entry)
		if e != nil {
			return netip.Addr{}, false
		}
		a = ap.Addr()
	}
	return a.Unmap().WithZone(""), true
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
