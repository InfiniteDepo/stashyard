// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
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
	addrs, err := resolve(ctx, host)
	if err != nil {
		return fmt.Errorf("%w: resolve %s: %v", ErrUpstream, host, err) //nolint:errorlint // a lookup failure
	}
	for _, a := range addrs {
		if !public(a) {
			return fmt.Errorf("%w: the upstream named %s, which is not a public address", ErrUpstream, host)
		}
	}
	return nil
}

func resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a}, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

func public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsValid() && !a.IsLoopback() && !a.IsPrivate() && !a.IsLinkLocalUnicast() && !a.IsLinkLocalMulticast() &&
		!a.IsUnspecified() && !a.IsMulticast() && !inRefused(a)
}

// internalHost reports whether a host resolves, and to an address that is not public.
func internalHost(ctx context.Context, host string) bool {
	addrs, err := resolve(ctx, host)
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if !public(a) {
			return true
		}
	}
	return false
}

type redirectHostsKey struct{}

func withRedirectHosts(ctx context.Context, hosts []string) context.Context {
	if len(hosts) == 0 {
		return ctx
	}
	return context.WithValue(ctx, redirectHostsKey{}, hosts)
}

// CheckRedirectHop refuses a redirect to another host that is not a public address (see CheckPublicHost), unless:
//
//   - it goes to the host the first request went to (any port): the configured upstream's own;
//   - the host is one of the remote's fileHosts (Upstream.RedirectHosts), which the admin trusts;
//   - the first request went to a host that is itself not public: the admin chose an internal upstream, which may
//     redirect to internal object storage (MinIO, an S3 VPC endpoint).
func CheckRedirectHop(req *http.Request, via []*http.Request) error {
	if len(via) == 0 {
		return CheckPublicHost(req.Context(), req.URL.Hostname())
	}
	if req.URL.Hostname() == via[0].URL.Hostname() {
		return nil
	}
	if hosts, _ := req.Context().Value(redirectHostsKey{}).([]string); slices.Contains(hosts, req.URL.Host) || slices.Contains(hosts, req.URL.Hostname()) {
		return nil
	}
	if internalHost(req.Context(), via[0].URL.Hostname()) {
		return nil // an internal upstream
	}
	return CheckPublicHost(req.Context(), req.URL.Hostname())
}
