// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"sync"
	"time"

	"github.com/infinitedepo/stashyard/internal/iam"
)

// credCache remembers password checks that succeeded, so a client sending the same Basic credentials on every
// request (package managers do) pays for bcrypt or a directory bind once per TTL, not once per request. It is
// process memory only: the key of an entry is an HMAC of the username and password under a random key made at
// start, so neither is kept, logged or written anywhere, and the HMAC is useless outside this process. Failed checks
// are never cached. A hit still loads the user, so a user disabled, locked, deleted or given a new password is
// refused at once on every node (see Service.cachedPassword).
type credCache struct {
	key [32]byte
	ttl time.Duration
	max int
	now func() time.Time

	mu       sync.Mutex
	items    map[[32]byte]*list.Element
	lru      *list.List // front: most recently used
	inFlight map[[32]byte]chan struct{}
}

type credEntry struct {
	key     [32]byte
	userID  int64
	method  string
	user    *iam.User // as checked: a hit needs the same password (iam.User.SamePassword)
	expires time.Time
}

// newCredCache returns a cache keeping up to max entries for ttl; ttl <= 0 or max <= 0 returns nil, which caches
// nothing.
func newCredCache(ttl time.Duration, max int) *credCache {
	if ttl <= 0 || max <= 0 {
		return nil
	}
	c := &credCache{ttl: ttl, max: max, now: time.Now, items: map[[32]byte]*list.Element{}, lru: list.New(),
		inFlight: map[[32]byte]chan struct{}{}}
	if _, err := rand.Read(c.key[:]); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return c
}

// hash keys an entry by the username as the store finds it (lowercased), so case variants share one entry.
func (c *credCache) hash(username, password string) [32]byte {
	m := hmac.New(sha256.New, c.key[:])
	m.Write([]byte(strings.ToLower(username)))
	m.Write([]byte{0})
	m.Write([]byte(password))
	var k [32]byte
	m.Sum(k[:0])
	return k
}

func (c *credCache) get(username, password string) (credEntry, bool) {
	if c == nil {
		return credEntry{}, false
	}
	k := c.hash(username, password)
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.items[k]
	if !ok {
		return credEntry{}, false
	}
	e := el.Value.(*credEntry)
	if !c.now().Before(e.expires) {
		c.lru.Remove(el)
		delete(c.items, k)
		return credEntry{}, false
	}
	c.lru.MoveToFront(el)
	return *e, true
}

func (c *credCache) put(username, password string, user *iam.User, method string) {
	if c == nil {
		return
	}
	k := c.hash(username, password)
	c.mu.Lock()
	defer c.mu.Unlock()
	ttl := c.ttl
	if method == MethodLDAP {
		// The directory's own answers are reused for directoryCacheTTL; a directory-side disable or password
		// change keeps that latency here too.
		ttl = min(ttl, directoryCacheTTL)
	}
	e := &credEntry{key: k, userID: user.ID, method: method, user: user, expires: c.now().Add(ttl)}
	if el, ok := c.items[k]; ok {
		el.Value = e
		c.lru.MoveToFront(el)
		return
	}
	c.items[k] = c.lru.PushFront(e)
	for c.lru.Len() > c.max {
		oldest := c.lru.Back()
		c.lru.Remove(oldest)
		delete(c.items, oldest.Value.(*credEntry).key)
	}
}

func (c *credCache) remove(username, password string) {
	if c == nil {
		return
	}
	k := c.hash(username, password)
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.items[k]; ok {
		c.lru.Remove(el)
		delete(c.items, k)
	}
}

// lead makes the caller the one checking these credentials in full, and returns its finish, or returns a channel
// closed when the check already running for them finishes: a build tool's parallel requests with one password then
// cost one check, and the others find its result in the cache. A failed check is not shared; its waiters check in
// full themselves.
func (c *credCache) lead(username, password string) (finish func(), running <-chan struct{}) {
	if c == nil {
		return func() {}, nil
	}
	k := c.hash(username, password)
	c.mu.Lock()
	defer c.mu.Unlock()
	if ch, ok := c.inFlight[k]; ok {
		return nil, ch
	}
	ch := make(chan struct{})
	c.inFlight[k] = ch
	return sync.OnceFunc(func() {
		c.mu.Lock()
		delete(c.inFlight, k)
		c.mu.Unlock()
		close(ch)
	}), nil
}

// clear forgets every entry.
func (c *credCache) clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.items)
	c.lru.Init()
}

func (c *credCache) len() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lru.Len()
}
