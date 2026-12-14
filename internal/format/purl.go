// SPDX-License-Identifier: Apache-2.0

package format

import (
	"context"
	"strconv"
	"time"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/cache"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// PURLStale reports whether the package URL stored with a distribution package (deb, apk, rpm) must be derived
// again from the package before the vulnerability gate checks it: it is missing or has no version (a file fetched
// without an index listing it), or its distro qualifier is not distro, the release of the repository holding it
// ("" for none): it was stored before the repository's distribution was set or changed.
func PURLStale(purl, distro string) bool {
	p, err := packageurl.FromString(purl)
	return err != nil || p.Version == "" || p.Qualifiers.Map()["distro"] != distro
}

// SetPURL records purl as the package URL of a stored artifact and returns the artifact with it, and schedules
// re-evaluation. If the record cannot be updated (the artifact changed meanwhile), the returned copy still has
// purl, so the download is checked with it.
//
// A replica's artifact is not updated (see Recordable): it is returned with purl, and its record follows the home's.
func (s *Services) SetPURL(ctx context.Context, a *artifact.Artifact, purl string) *artifact.Artifact {
	if a.PURL == purl {
		return a
	}
	withPURL := func() *artifact.Artifact {
		c := *a
		c.PURL = purl
		return &c
	}
	if !s.Recordable(ctx, a) {
		s.memoize().remember(a, purl)
		return withPURL()
	}
	updated, err := s.Artifacts.SetPURL(ctx, a.RepositoryID, a.Path, a.Digest, purl)
	if err != nil {
		if s.Log != nil {
			s.Log.Warn("update a package URL", "path", a.Path, "purl", purl, "err", err)
		}
		return withPURL()
	}
	if s.Gate != nil {
		s.Gate.Changed()
	}
	return updated
}

// RefuseUnchecked reports whether a download through rp of a distribution package whose package URL cannot be
// derived must be refused: only when the vulnerability gate blocks downloads through rp. With the gate off or in
// report-only mode, the package is served with the package URL it has.
func (s *Services) RefuseUnchecked(rp *repo.Repository) bool {
	return s.Gate != nil && s.Gate.Policy(rp).Mode == repo.VulnBlock
}

// Recordable reports whether what a download derives from a stored artifact (a package URL, checksums) may be
// recorded with it. A replica's artifacts are written by replication alone, as copies of its home's (ADR 0018): what
// the home derives reaches the replica with the artifact, and a write here would differ from the home and be undone
// by the next pull. Neither are a fenced home's (being moved to another site): it accepts no change. When the
// repository holding the artifact cannot be read, nothing is recorded.
func (s *Services) Recordable(ctx context.Context, a *artifact.Artifact) bool {
	lookup := s.repository
	if lookup == nil {
		if s.Repos == nil {
			return true
		}
		lookup = s.Repos.GetByID
	}
	m := s.memoize()
	key := strconv.FormatInt(a.RepositoryID, 10)
	if not, ok := m.unrecordable.Get(key); ok {
		return !not
	}
	rp, err := lookup(ctx, a.RepositoryID)
	if err != nil {
		return false
	}
	not := rp.IsReplica() || rp.Fenced()
	m.unrecordable.Set(key, not)
	return !not
}

// ForgetRepositories drops what Recordable and KnownPURL remember: a repository changed (promoted, demoted, fenced or
// unfenced) on some node. The application calls it on every repository change notification.
func (s *Services) ForgetRepositories() {
	m := s.memoize()
	m.unrecordable.Clear()
	m.purls.Clear()
}

// KnownPURL returns a with the package URL derived for it before (SetPURL), if its package URL is not recorded (a
// replica's artifact, or a fenced home's) and the one derived then still fits distro (PURLStale): a download then
// does not read the package again.
func (s *Services) KnownPURL(ctx context.Context, a *artifact.Artifact, distro string) (*artifact.Artifact, bool) {
	if s.Recordable(ctx, a) {
		return nil, false
	}
	purl, ok := s.memoize().purls.Get(purlKey(a))
	if !ok || PURLStale(purl, distro) {
		return nil, false
	}
	c := *a
	c.PURL = purl
	return &c, true
}

// memoTTL bounds how long Recordable trusts what it found, if a change notification is missed. memoMax bounds the
// package URLs remembered.
const (
	memoTTL = 30 * time.Second
	memoMax = 10000
)

type recordMemo struct {
	unrecordable *cache.Cache[bool]   // by repository id
	purls        *cache.Cache[string] // by repository id, path and digest
}

func (s *Services) memoize() *recordMemo {
	s.memoMu.Lock()
	defer s.memoMu.Unlock()
	if s.memo == nil {
		s.memo = &recordMemo{unrecordable: cache.New[bool](memoTTL), purls: cache.New[string](5 * time.Minute)}
	}
	return s.memo
}

func purlKey(a *artifact.Artifact) string {
	return strconv.FormatInt(a.RepositoryID, 10) + "\x00" + a.Path + "\x00" + a.Digest
}

func (m *recordMemo) remember(a *artifact.Artifact, purl string) {
	if m.purls.Len() >= memoMax {
		m.purls.Clear()
	}
	m.purls.Set(purlKey(a), purl)
}
