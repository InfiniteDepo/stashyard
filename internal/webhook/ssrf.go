// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/infinitedepo/stashyard/internal/buildinfo"
)

// blockedPrefixes are the addresses a webhook may not reach unless the configuration allows them
// (webhooks.allowedNetworks): this host, link-local networks (where cloud metadata services listen), private and
// shared networks, and addresses that are not unicast.
var blockedPrefixes = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",          // "this network", including 0.0.0.0, which reaches this host
		"192.88.99.0/24",     // 6to4 relay anycast (deprecated)
		"10.0.0.0/8",         // private
		"100.64.0.0/10",      // shared address space (carrier-grade NAT)
		"127.0.0.0/8",        // loopback
		"169.254.0.0/16",     // link-local, including the metadata service at 169.254.169.254
		"172.16.0.0/12",      // private
		"192.0.0.0/24",       // IETF protocol assignments
		"192.168.0.0/16",     // private
		"198.18.0.0/15",      // benchmarking
		"224.0.0.0/4",        // multicast
		"240.0.0.0/4",        // reserved, including broadcast
		"::/96",              // unspecified and IPv4-compatible (deprecated), which embed an IPv4 address
		"::1/128",            // loopback
		"64:ff9b::/96",       // NAT64, which can reach any IPv4 address above
		"64:ff9b:1::/48",     // local-use NAT64
		"2002::/16",          // 6to4, which embeds an IPv4 address
		"fc00::/7",           // unique local, including the fd00:ec2::254 metadata service
		"fe80::/10",          // link-local
		"fec0::/10",          // site-local (deprecated)
		"ff00::/8",           // multicast
		"::ffff:0:0/96",      // IPv4-mapped (addresses are unmapped first; kept in case)
		"100::/64",           // discard
		"2001:db8::/32",      // documentation
		"2001::/32",          // Teredo, which embeds an IPv4 address
		"192.0.2.0/24",       // documentation (TEST-NET-1)
		"198.51.100.0/24",    // documentation (TEST-NET-2)
		"203.0.113.0/24",     // documentation (TEST-NET-3)
		"255.255.255.255/32", // broadcast
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

// ErrAddressNotAllowed is returned for a webhook URL whose host is, or resolves to, an address webhooks may not
// reach.
var ErrAddressNotAllowed = errors.New("address not allowed for webhooks")

// Guard decides which addresses webhooks may reach. Global webhooks and repository webhooks have guards of their
// own: an administrator's allowed networks are not open to every repository manager.
type Guard struct {
	// Allowed are networks reachable even though they are blocked by default.
	Allowed []netip.Prefix
	// AllowInsecureHTTP lets http:// URLs reach any allowed address; without it, http:// is only for addresses in
	// Allowed (an internal network the operator opened), and public receivers need https.
	AllowInsecureHTTP bool
	// Setting names the configuration key of Allowed, for messages.
	Setting string
}

func (g Guard) allowed(addr netip.Addr) bool {
	for _, p := range g.Allowed {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Check returns ErrAddressNotAllowed (wrapped, naming the address) if a webhook may not connect to addr. The
// details are for the server log and for an address the caller typed; deliveries store only ErrAddressNotAllowed.
func (g Guard) Check(addr netip.Addr) error {
	addr = addr.Unmap()
	if g.allowed(addr) {
		return nil
	}
	if !addr.IsValid() || addr.Zone() != "" {
		return fmt.Errorf("%w: %s", ErrAddressNotAllowed, addr)
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %s is in %s (allow it in %s)", ErrAddressNotAllowed, addr, p, g.setting())
		}
	}
	return nil
}

func (g Guard) setting() string {
	if g.Setting == "" {
		return "webhooks.allowedNetworks"
	}
	return g.Setting
}

// checkPlain is Check for a plain http:// connection: unless insecure HTTP is allowed, the address must be in an
// allowed network.
func (g Guard) checkPlain(addr netip.Addr) error {
	if err := g.Check(addr); err != nil {
		return err
	}
	if !g.AllowInsecureHTTP && !g.allowed(addr.Unmap()) {
		return fmt.Errorf("%w: %s: http:// is only for networks in %s (or with webhooks.allowInsecureHTTP); use https",
			ErrAddressNotAllowed, addr, g.setting())
	}
	return nil
}

// plainKey marks the context of a request sent over plain http.
type plainKey struct{}

// control runs after DNS resolution, for every address the dialer is about to connect to, so a name that
// resolves (or is rebound) to a blocked address is refused too.
func (g Guard) control(address string, plain bool) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrAddressNotAllowed, address)
	}
	if plain {
		return g.checkPlain(ap.Addr())
	}
	return g.Check(ap.Addr())
}

// Client returns the HTTP client webhooks are delivered with. It connects only to addresses Guard allows, checked
// on the address actually dialled (and, for http:// requests, only to allowed networks unless insecure HTTP is
// allowed); it uses no proxy (which would connect on its behalf, unchecked) and follows no redirects (a 3xx
// response is a failed delivery).
func (g Guard) Client(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			plain, _ := ctx.Value(plainKey{}).(bool)
			d := &net.Dialer{Timeout: timeout, Control: func(_, a string, _ syscall.RawConn) error {
				return g.control(a, plain)
			}}
			return d.DialContext(ctx, network, address)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
	}
	return &http.Client{Transport: tr, Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// withScheme marks ctx for a request to u, so the dialer applies the plain-http rule.
func withScheme(ctx context.Context, u string) context.Context {
	return context.WithValue(ctx, plainKey{}, strings.HasPrefix(strings.ToLower(u), "http:"))
}

// numericHost matches host names made only of numbers (decimal, octal or 0x hex parts), such as 2130706433 or
// 0x7f.1, which some resolvers read as IPv4 addresses.
var numericHost = regexp.MustCompile(`(?i)^(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]+))*\.?$`)

// lookup resolves host names for ValidateURL; tests replace it.
var lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// ValidateURL checks a webhook URL when it is saved: http or https, a host, no credentials, a literal IP address
// only in dotted (or IPv6) form and one the guard allows, and for http:// a host in the allowed networks unless
// insecure HTTP is allowed. Host names are checked again on the dialled address when a delivery connects.
func (g Guard) ValidateURL(ctx context.Context, raw string) error {
	if len(raw) > 2000 {
		return errors.New("url is too long")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("url does not parse")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("url must be http or https")
	}
	host := u.Hostname()
	if u.Host == "" || host == "" {
		return errors.New("url needs a host")
	}
	if u.User != nil {
		return errors.New("url must not hold credentials: receivers verify the signature instead")
	}
	if u.Fragment != "" {
		return errors.New("url must not have a fragment")
	}
	plain := u.Scheme == "http"
	if a, err := netip.ParseAddr(host); err == nil {
		if plain {
			return g.checkPlain(a)
		}
		return g.Check(a)
	}
	if numericHost.MatchString(host) {
		return errors.New("url host must be a DNS name, a dotted-decimal IPv4 address or an IPv6 address")
	}
	if plain && !g.AllowInsecureHTTP {
		// http:// is for internal receivers: every address of the name must be in an allowed network. The
		// addresses are not named in the error, which repository managers see.
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		addrs, err := lookup(lctx, host)
		if err != nil || len(addrs) == 0 {
			return errors.New("url uses http:// but its host does not resolve; use https")
		}
		for _, a := range addrs {
			if !g.allowed(a.Unmap()) {
				return fmt.Errorf("url uses http:// for a host outside %s; use https", g.setting())
			}
		}
	}
	return nil
}

// urlInText matches a URL in an error message, up to the next space or quote.
var urlInText = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s"'/?#]*[^\s"']*`)

// Redact returns the text of err with every URL in it cut down to its scheme and host: a webhook URL's path or
// query may hold a token (many receivers authenticate that way), and its user info a password. Use it on every
// delivery error before it is stored, logged or shown.
func Redact(err error) string {
	if err == nil {
		return ""
	}
	return urlInText.ReplaceAllStringFunc(err.Error(), origin)
}

// origin returns scheme://host of u, without user info, path, query or fragment.
func origin(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.Host == "" {
		return "(url redacted)"
	}
	return p.Scheme + "://" + p.Host
}

// userAgent is sent with every delivery.
func userAgent() string { return "Stashyard-Webhook/" + buildinfo.Version }
