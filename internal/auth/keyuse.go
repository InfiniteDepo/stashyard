// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// KeyUseOptions configures how API key use is recorded and when a change in how a key is used goes to the audit
// log (requirements §7.2: "every key ... use pattern change is in the audit log").
type KeyUseOptions struct {
	// Interval spaces the database writes that record a key's use (last used, from which address): at most one per
	// key per interval on each node, unless the key is used from a network it was not seen on. Default 1m.
	Interval time.Duration
	// IdleAfter audits a key's first use after it was idle this long (token.use-pattern, reason idle); 0 turns it
	// off.
	IdleAfter time.Duration
	// NewNetwork audits a key's use from a network none of its last uses came from (reason new-network).
	NewNetwork bool
	// IPv4Prefix and IPv6Prefix size the networks compared: 24 and 64 by default, so a client moving within its
	// subnet is not a change.
	IPv4Prefix, IPv6Prefix int
}

func (o *KeyUseOptions) defaults() {
	if o.Interval <= 0 {
		o.Interval = time.Minute
	}
	if o.IPv4Prefix <= 0 || o.IPv4Prefix > 32 {
		o.IPv4Prefix = 24
	}
	if o.IPv6Prefix <= 0 || o.IPv6Prefix > 128 {
		o.IPv6Prefix = 64
	}
}

// Network returns the network of addr that use patterns compare, e.g. 192.0.2.0/24; addr itself if it is not an
// IP address.
func (o KeyUseOptions) Network(addr string) string {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		if h, _, e := net.SplitHostPort(addr); e == nil {
			ip, err = netip.ParseAddr(h)
		}
	}
	if err != nil {
		return addr
	}
	ip = ip.Unmap().WithZone("")
	bits := o.IPv6Prefix
	if ip.Is4() {
		bits = o.IPv4Prefix
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return ip.String()
	}
	return p.String()
}

// keyUseTracker decides, in memory and without blocking the request, whether a key's use needs a database write,
// and makes the write in the background. Each node remembers, per key, the few networks it recorded the key's use
// from recently and when, so a key used constantly costs one write per network per interval per node, even when its
// requests alternate between networks (dual-stack clients, NAT pools).
type keyUseTracker struct {
	opts  KeyUseOptions
	store *iam.Store
	audit *audit.Log
	log   func(msg string, args ...any)
	now   func() time.Time

	mu   sync.Mutex
	seen map[int64]keySeen
	// sweepAt is when stale entries are next dropped from seen.
	sweepAt time.Time
}

// keySeen is the networks a node recently recorded one key's use from, oldest first.
type keySeen []netSeen

type netSeen struct {
	network string
	at      time.Time
}

// recentNetworks bounds the networks remembered per key.
const recentNetworks = 4

func newKeyUseTracker(opts KeyUseOptions, store *iam.Store, log *audit.Log, debug func(string, ...any)) *keyUseTracker {
	opts.defaults()
	return &keyUseTracker{opts: opts, store: store, audit: log, log: debug, now: time.Now, seen: map[int64]keySeen{}}
}

// keyUse is one use of a key that needs recording.
type keyUse struct {
	token   *iam.Token
	owner   string
	ip      string
	network string
	reasons []string
}

// observe is called on every request authenticated by key t. It returns the write to make, or nil when this node
// recorded the key's use from the same network within the interval, which is the common case and costs one map
// lookup.
func (k *keyUseTracker) observe(t *iam.Token, owner, ip string) *keyUse {
	now := k.now()
	network := k.opts.Network(ip)
	k.mu.Lock()
	s := k.seen[t.ID]
	for _, n := range s {
		if n.network == network && now.Sub(n.at) < k.opts.Interval {
			k.mu.Unlock()
			return nil
		}
	}
	// Record this network as written now: drop its old entry and expired ones, keep the newest few.
	next := make(keySeen, 0, recentNetworks)
	for _, n := range s {
		if n.network != network && now.Sub(n.at) < k.opts.Interval {
			next = append(next, n)
		}
	}
	if len(next) >= recentNetworks {
		next = next[len(next)-recentNetworks+1:]
	}
	k.seen[t.ID] = append(next, netSeen{network: network, at: now})
	if now.After(k.sweepAt) {
		for id, e := range k.seen {
			if now.Sub(e[len(e)-1].at) >= k.opts.Interval {
				delete(k.seen, id)
			}
		}
		k.sweepAt = now.Add(k.opts.Interval)
	}
	k.mu.Unlock()

	u := &keyUse{token: t, owner: owner, ip: ip, network: network}
	// What changed, judged from the key as it was read for this request. The write checks again in the database,
	// so that one node records (and audits) each change.
	if k.opts.NewNetwork && len(t.KnownNetworks) > 0 && !slices.Contains(t.KnownNetworks, network) {
		u.reasons = append(u.reasons, iam.UseNewNetwork)
	}
	if k.opts.IdleAfter > 0 && t.LastUsedAt != nil && now.Sub(*t.LastUsedAt) >= k.opts.IdleAfter {
		u.reasons = append(u.reasons, iam.UseIdle)
	}
	return u
}

// record writes u and audits a use pattern change. It runs in the background, after the request has gone on.
func (k *keyUseTracker) record(ctx context.Context, u *keyUse) {
	ch, err := k.store.RecordTokenUse(ctx, u.token.ID, iam.TokenUse{IP: u.ip, Network: u.network, Reasons: u.reasons,
		Interval: k.opts.Interval, IdleAfter: k.opts.IdleAfter})
	if err != nil {
		k.log("record key use", "err", err)
		return
	}
	if len(ch.Reasons) == 0 || k.audit == nil {
		return
	}
	details := map[string]any{"token": u.token.ID, "name": u.token.Name, "reasons": ch.Reasons, "network": u.network,
		"knownNetworks": ch.KnownNetworks}
	if ch.LastUsedAt != nil {
		details["lastUsedAt"] = ch.LastUsedAt.UTC().Format(time.RFC3339)
		details["idleFor"] = k.now().Sub(*ch.LastUsedAt).Round(time.Second).String()
	}
	if ch.LastUsedIP != "" {
		details["lastUsedIP"] = ch.LastUsedIP
	}
	k.audit.Record(ctx, audit.Entry{Actor: u.owner, Action: "token.use-pattern", Target: u.owner, IP: u.ip,
		Success: true, Details: details})
}
