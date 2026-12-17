// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
)

// refused are ranges besides loopback, private and link-local that reach no public host: shared address space
// (carrier-grade NAT), "this network", benchmarking, the reserved class E, and the IPv6 transition ranges that
// embed an IPv4 address (NAT64, 6to4 and Teredo).
var refused = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("2001::/32")}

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
//
// The name is checked again when it is dialled, on the address actually connected to, if ctx carries WithDialCheck
// (the Fetcher's requests do): a name that resolves to a public address here and to an internal one a moment later
// is refused then too.
func CheckPublicHost(ctx context.Context, host string) error {
	if pc, _ := ctx.Value(publicHostsKey{}).(*publicHosts); pc != nil {
		pc.add(host)
	}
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
	return lookupNetIP(ctx, "ip", host)
}

// lookupNetIP resolves names for the checks above; tests replace it. The dialer resolves on its own, so a name
// could resolve differently there: GuardedDial checks that address too.
var lookupNetIP = net.DefaultResolver.LookupNetIP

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

// publicHosts are the hosts a request's dials must reach on public addresses only: those CheckPublicHost checked,
// which upstream data named. A redirect's request has its first request's context, so it shares the set.
type publicHosts struct {
	mu    sync.Mutex
	hosts map[string]bool
}

type publicHostsKey struct{}

func (p *publicHosts) add(host string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hosts[strings.ToLower(host)] = true
}

func (p *publicHosts) has(host string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hosts[strings.ToLower(host)]
}

// WithDialCheck returns ctx carrying a set of hosts CheckPublicHost adds to, which a GuardedDial checks again on the
// address it connects to. A ctx that already carries one is returned as it is.
func WithDialCheck(ctx context.Context) context.Context {
	if _, ok := ctx.Value(publicHostsKey{}).(*publicHosts); ok {
		return ctx
	}
	return context.WithValue(ctx, publicHostsKey{}, &publicHosts{hosts: map[string]bool{}})
}

// GuardedDial returns d's DialContext, refusing to connect to a host of the request's WithDialCheck set unless the
// address it is about to connect to, after resolution, is public. The check runs on every address tried, so a name
// rebound between CheckPublicHost and the connection cannot reach an internal address. Hosts outside the set (the
// configured upstream, fileHosts, an internal upstream's own redirects) connect as before. Through a proxy, the
// proxy is what is dialled, and the proxy resolves the target.
func GuardedDial(d *net.Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		pc, _ := ctx.Value(publicHostsKey{}).(*publicHosts)
		host, _, err := net.SplitHostPort(address)
		if pc == nil || err != nil || !pc.has(host) {
			return d.DialContext(ctx, network, address)
		}
		guarded := *d
		guarded.Control = func(network, a string, c syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(a)
			if err != nil || !public(ap.Addr()) {
				return fmt.Errorf("%w: %s resolved to %s, which is not a public address", ErrUpstream, host, a)
			}
			if d.Control != nil {
				return d.Control(network, a, c)
			}
			return nil
		}
		return guarded.DialContext(ctx, network, address)
	}
}
