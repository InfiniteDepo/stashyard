// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"fmt"
	"net"
	"net/netip"
)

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
			a.IsMulticast() || !a.IsValid() {
			return fmt.Errorf("%w: the upstream named %s, which is not a public address", ErrUpstream, host)
		}
	}
	return nil
}
