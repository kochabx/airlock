// Package netguard is the one place outbound HTTP is hardened: which
// addresses a request may reach (SSRF), how redirects are handled and the
// TLS floor every client uses. It imports only the standard library.
package netguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"syscall"
	"time"
)

// ErrBlockedAddress is returned when a dial targets an address the guard
// refuses.
var ErrBlockedAddress = errors.New("destination address is not allowed")

var (
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	cgnat       = netip.MustParsePrefix("100.64.0.0/10")
	nat64       = netip.MustParsePrefix("64:ff9b::/96")
	metadata    = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"), // AWS, GCP, Azure, OpenStack
		netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud
		netip.MustParseAddr("fd00:ec2::254"),   // AWS IPv6
	}
)

// BlockedAddr reports whether addr is internal or otherwise unsafe to reach
// from a request whose destination an outside party chose: loopback,
// private, link-local, multicast, unspecified, 0.0.0.0/8, CGNAT, NAT64 and
// cloud metadata addresses.
func BlockedAddr(addr netip.Addr) bool { return Blocked(addr, false) }

// Blocked is BlockedAddr that lets loopback, private and CGNAT addresses
// through when allowPrivate; link-local, multicast, unspecified, NAT64 and
// metadata addresses stay refused either way.
func Blocked(addr netip.Addr, allowPrivate bool) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap()
	switch {
	case addr.IsUnspecified(), addr.IsMulticast(), addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast(),
		addr.IsInterfaceLocalMulticast(), thisNetwork.Contains(addr), nat64.Contains(addr):
		return true
	}
	if slices.Contains(metadata, addr) {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || cgnat.Contains(addr) {
		return !allowPrivate
	}
	return false
}

// GuardedDialContext dials like net.Dialer but checks the address actually
// connected to, after DNS resolution, so a name that rebinds to an internal
// address between check and use is still refused.
func GuardedDialContext(allowPrivate bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	d.Control = func(_, address string, _ syscall.RawConn) error {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		ip, err := netip.ParseAddr(host)
		if err != nil || Blocked(ip, allowPrivate) {
			return fmt.Errorf("%w: %s", ErrBlockedAddress, host)
		}
		return nil
	}
	return d.DialContext
}

// TransportOptions configures NewTransport.
type TransportOptions struct {
	// TLS is the client TLS configuration (CA, client certificate); its
	// MinVersion is raised to TLS 1.2.
	TLS *tls.Config
	// DenyPrivate enables strict checks for destinations chosen by clients.
	DenyPrivate bool
	// ResponseHeaderTimeout bounds the wait for response headers without
	// bounding a long streamed body (0: none).
	ResponseHeaderTimeout time.Duration
}

// NewTransport clones http.DefaultTransport (proxy, pooling and timeouts)
// and applies opts.
func NewTransport(opts TransportOptions) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConns = 128
	tr.MaxIdleConnsPerHost = 64
	tr.IdleConnTimeout = 90 * time.Second
	cfg := opts.TLS
	if cfg == nil {
		cfg = &tls.Config{}
	} else {
		cfg = cfg.Clone()
	}
	cfg.MinVersion = max(cfg.MinVersion, tls.VersionTLS12)
	tr.TLSClientConfig = cfg
	tr.DialContext = GuardedDialContext(!opts.DenyPrivate)
	tr.Proxy = nil
	tr.ResponseHeaderTimeout = opts.ResponseHeaderTimeout
	return tr
}

// NoRedirect is an http.Client CheckRedirect that hands the redirect
// response back instead of following it, so credentials set on the request
// never reach another host or a downgraded scheme.
func NoRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// ClientOptions configures NewClient.
type ClientOptions struct {
	Transport       TransportOptions
	Timeout         time.Duration
	FollowRedirects bool
}

// NewClient constructs a hardened outbound *http.Client using NewTransport.
// Redirects are refused by default unless FollowRedirects is true.
func NewClient(opts ClientOptions) *http.Client {
	c := &http.Client{
		Transport: NewTransport(opts.Transport),
		Timeout:   opts.Timeout,
	}
	if !opts.FollowRedirects {
		c.CheckRedirect = NoRedirect
	}
	return c
}

// DrainAndClose drains up to 64 KiB from body so HTTP/1.1 keep-alive
// connections can be reused, then closes body.
func DrainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 64<<10))
	_ = body.Close()
}

// ValidateSecureURL accepts an absolute https URL, or an http URL on a
// loopback host when allowLoopbackHTTP.
func ValidateSecureURL(raw string, allowLoopbackHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL: %w", err)
	}
	if u.Host == "" {
		return fmt.Errorf("URL %q has no host", raw)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if allowLoopbackHTTP && IsLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("URL %q must use https", raw)
	}
	return fmt.Errorf("URL %q must use https", raw)
}

// IsSecureURL reports whether u is https, or http on a loopback host.
func IsSecureURL(u *url.URL) bool {
	return u != nil && (u.Scheme == "https" || (u.Scheme == "http" && IsLoopbackHost(u.Hostname())))
}

// IsLoopbackHost reports whether host is localhost or a loopback literal.
func IsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// NewHTTPClient applies address checks and refuses redirects.
func NewHTTPClient(opts TransportOptions) *http.Client {
	return &http.Client{Transport: NewTransport(opts), CheckRedirect: NoRedirect}
}
