// SPDX-License-Identifier: Apache-2.0

package format

import (
	"context"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/artifact"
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
func (s *Services) SetPURL(ctx context.Context, a *artifact.Artifact, purl string) *artifact.Artifact {
	if a.PURL == purl {
		return a
	}
	updated, err := s.Artifacts.SetPURL(ctx, a.RepositoryID, a.Path, a.Digest, purl)
	if err != nil {
		if s.Log != nil {
			s.Log.Warn("update a package URL", "path", a.Path, "purl", purl, "err", err)
		}
		c := *a
		c.PURL = purl
		return &c
	}
	if s.Gate != nil {
		s.Gate.Changed()
	}
	return updated
}
