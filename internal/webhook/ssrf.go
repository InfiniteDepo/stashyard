// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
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
		"::/128",             // unspecified
		"::1/128",            // loopback
		"64:ff9b::/96",       // NAT64, which can reach any IPv4 address above
		"64:ff9b:1::/48",     // local-use NAT64
		"2002::/16",          // 6to4, which embeds an IPv4 address
		"fc00::/7",           // unique local, including the fd00:ec2::254 metadata service
		"fe80::/10",          // link-local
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

// Guard decides which addresses webhooks may reach.
type Guard struct {
	// Allowed are networks reachable even though they are blocked by default (webhooks.allowedNetworks).
	Allowed []netip.Prefix
}

// Check returns ErrAddressNotAllowed (wrapped) if a webhook may not connect to addr.
func (g Guard) Check(addr netip.Addr) error {
	addr = addr.Unmap()
	for _, p := range g.Allowed {
		if p.Contains(addr) {
			return nil
		}
	}
	if !addr.IsValid() || addr.Zone() != "" {
		return fmt.Errorf("%w: %s", ErrAddressNotAllowed, addr)
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("%w: %s is in %s (allow it in webhooks.allowedNetworks)", ErrAddressNotAllowed, addr, p)
		}
	}
	return nil
}

// control runs after DNS resolution, for every address the dialer is about to connect to, so a name that
// resolves (or is rebound) to a blocked address is refused too.
func (g Guard) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrAddressNotAllowed, address)
	}
	return g.Check(ap.Addr())
}

// Client returns the HTTP client webhooks are delivered with. It connects only to addresses Guard allows, checked
// on the address actually dialled; it uses no proxy (which would connect on its behalf, unchecked) and follows no
// redirects (a 3xx response is a failed delivery).
func (g Guard) Client(timeout time.Duration) *http.Client {
	d := &net.Dialer{Timeout: timeout, Control: g.control}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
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

// ValidateURL checks a webhook URL when it is saved: http or https, a host, no credentials, and, for a literal IP
// address, one the guard allows. Host names are checked when a delivery connects.
func (g Guard) ValidateURL(raw string) error {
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
	if u.Host == "" || u.Hostname() == "" {
		return errors.New("url needs a host")
	}
	if u.User != nil {
		return errors.New("url must not hold credentials: receivers verify the signature instead")
	}
	if u.Fragment != "" {
		return errors.New("url must not have a fragment")
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil {
		if err := g.Check(a); err != nil {
			return err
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
