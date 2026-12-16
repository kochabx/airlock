package httpserver

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ProxyTrust decides whether a request reached the gateway through a
// configured reverse proxy, whose X-Forwarded-* headers may then be
// believed. Without a match those headers are attacker-controlled input.
type ProxyTrust []netip.Prefix

// NewProxyTrust parses addresses and CIDRs; invalid entries are skipped
// (the HTTP engine reports them when it applies the same list).
func NewProxyTrust(entries []string) ProxyTrust {
	var out ProxyTrust
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if p, err := netip.ParsePrefix(e); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(e); err == nil {
			out = append(out, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	}
	return out
}

// Trusted reports whether r's direct peer is a trusted proxy.
func (t ProxyTrust) Trusted(r *http.Request) bool {
	if len(t) == 0 || r == nil {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range t {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// HTTPS reports whether the request scheme as the client saw it is https.
func (t ProxyTrust) HTTPS(r *http.Request) bool { return t.https(r) }

// Host is the host the client addressed.
func (t ProxyTrust) Host(r *http.Request) string { return t.host(r) }

// forwardedProto is the request scheme as the client saw it.
func (t ProxyTrust) https(r *http.Request) bool {
	return r.TLS != nil || t.Trusted(r) && strings.EqualFold(firstValue(r.Header.Get(headerForwardedProto)), "https")
}

// host is the host the client addressed: X-Forwarded-Host from a trusted
// proxy, the Host header otherwise.
func (t ProxyTrust) host(r *http.Request) string {
	if t.Trusted(r) {
		if h := firstValue(r.Header.Get(headerForwardedHost)); h != "" {
			return h
		}
	}
	return r.Host
}

func firstValue(v string) string {
	if i := strings.IndexByte(v, ','); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}
