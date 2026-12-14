// SPDX-License-Identifier: Apache-2.0

package format

import (
	"context"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/artifact"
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
// by the next pull. When the repository holding the artifact cannot be read, nothing is recorded.
func (s *Services) Recordable(ctx context.Context, a *artifact.Artifact) bool {
	if s.Repos == nil {
		return true
	}
	rp, err := s.Repos.GetByID(ctx, a.RepositoryID)
	return err == nil && !rp.IsReplica()
}
