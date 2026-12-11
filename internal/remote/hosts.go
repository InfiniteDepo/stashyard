// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
)

// refused are ranges besides loopback, private and link-local that reach no public host: shared address space
// (carrier-grade NAT), "this network", and NAT64 (which embeds any IPv4 address).
var refused = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("64:ff9b::/96")}

func inRefused(a netip.Addr) bool {
	for _, p := range refused {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// CheckPublicHost refuses a host that upstream data (not the configuration) names, such as a token realm or a
// redirect target, when it is or resolves to a loopback, private, link-local or unspecified address: an upstream
// must not point the server at its own network. Hosts from the configuration (the upstream's, remote.fileHosts)
// are trusted and need no check.
func CheckPublicHost(ctx context.Context, host string) error {
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return fmt.Errorf("%w: resolve %s: %v", ErrUpstream, host, err) //nolint:errorlint // a lookup failure
		}
		addrs = ips
	}
	for _, a := range addrs {
		a = a.Unmap()
		if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsUnspecified() ||
			a.IsMulticast() || !a.IsValid() || inRefused(a) {
			return fmt.Errorf("%w: the upstream named %s, which is not a public address", ErrUpstream, host)
		}
	}
	return nil
}

// CheckRedirectHop refuses a redirect to another host that is not a public address (see CheckPublicHost). A redirect
// to the host the first request went to (any port) is the configured upstream's own and is allowed.
func CheckRedirectHop(req *http.Request, via []*http.Request) error {
	if len(via) > 0 && req.URL.Hostname() == via[0].URL.Hostname() {
		return nil
	}
	return CheckPublicHost(req.Context(), req.URL.Hostname())
}
