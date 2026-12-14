// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// maxSealedFile bounds a sealed file the signing endpoint reads.
const maxSealedFile = 1 << 20

// SigningDoc carries a repository's signing material from its home to a replica, so the replica signs its indexes
// with the same keys and serves byte-identical signed indexes. Each value is opened with the home's secrets key and
// sealed with a subkey of the peer's link key (link.go) for the way; the replica seals it again with its own.
type SigningDoc struct {
	FeedHeader
	Repository RepositoryRef `json:"repository"`
	Format     string        `json:"format"`
	// HomeID and CreatedAt are the repository's id and creation time at the home, which formats derive signing keys
	// and their creation times from.
	HomeID    int64      `json:"homeId"`
	CreatedAt time.Time  `json:"createdAt"`
	Material  []Material `json:"material"`
}

// identity is the home's identity of the repository the material is sealed with (sealAAD).
func (d *SigningDoc) identity() homeIdentity {
	return homeIdentity{ID: d.HomeID, Name: d.Repository.Name, Format: d.Format, CreatedAt: d.CreatedAt}
}

// Material is one sealed value of a repository's signing material.
type Material struct {
	// Kind is MaterialFile (the content of a sealed file at Path) or MaterialSeed (the signing seed).
	Kind   string `json:"kind"`
	Path   string `json:"path,omitempty"`
	Sealed string `json:"sealed"`
}

// signing serves a repository's signing material, sealed with a subkey of the peer's link key (link.go).
func (s *Service) signing(w http.ResponseWriter, r *http.Request, c *call) {
	g := s.repoFor(w, r, c, true)
	if g == nil || !s.feedIDParam(w, r, c) {
		return
	}
	rp, err := s.repos.Get(r.Context(), g.Name)
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	doc, err := s.signingMaterial(r.Context(), c, g, rp)
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	if len(doc.Material) > 0 {
		s.audit(r.Context(), audit.Entry{Actor: "peer:" + c.key.Peer, Action: "replication.signing", Target: g.Name,
			IP: s.opts.ClientIP(r), Success: true, Details: map[string]any{"key": c.key.ID, "values": len(doc.Material)}})
	}
	httpx.JSON(w, http.StatusOK, doc)
}

func (s *Service) signingMaterial(ctx context.Context, c *call, g *grantedRepo, rp *repo.Repository) (*SigningDoc, error) {
	doc := &SigningDoc{FeedHeader: c.state.header(), Repository: g.RepositoryRef, Format: rp.Format, HomeID: rp.ID,
		CreatedAt: rp.CreatedAt, Material: []Material{}}
	box := s.repos.Box()
	f, ok := format.Lookup(rp.Format)
	if !ok || !box.Enabled() {
		return doc, nil
	}
	var sealedLink string
	if err := s.pool.QueryRow(ctx, "SELECT coalesce(sealed_link_key, '') FROM replication_peers WHERE id = $1",
		c.key.peerID).Scan(&sealedLink); err != nil {
		return nil, err
	}
	if sealedLink == "" {
		return nil, fmt.Errorf("%w: peer %s has no link key to seal signing material with; set one at this site "+
			"(stashyard admin replication link-key %s) and enter it at the peer", httpx.ErrConflict, c.key.Peer,
			c.key.Peer)
	}
	link, err := box.Open(sealedLink)
	if err != nil {
		return nil, fmt.Errorf("open the link key of peer %s: %w", c.key.Peer, err)
	}
	key, err := sealKey(link, c.state.FeedID)
	if err != nil {
		return nil, err
	}
	add := func(kind, path string, plain []byte) error {
		sealed, err := sealLink(key, sealAAD(g.UID, kind, path, c.state.Epoch, doc.identity()), plain)
		if err != nil {
			return err
		}
		doc.Material = append(doc.Material, Material{Kind: kind, Path: path, Sealed: sealed})
		return nil
	}
	seedPath := ""
	if sd, ok := f.(format.Seeder); ok {
		seedPath = sd.SeedFile().Path
		if seed := box.DeriveKey(format.SigningSeedPurpose(rp.Format, rp.ID, rp.CreatedAt)); seed != nil {
			if err := add(MaterialSeed, "", seed); err != nil {
				return nil, err
			}
		}
	}
	if sl, ok := f.(format.Sealer); ok {
		for _, sf := range sl.SealedFiles() {
			if sf.Path == seedPath {
				continue // a replica's own copy of a seed
			}
			a, err := s.artifacts.Get(ctx, g.ID, sf.Path)
			if errors.Is(err, artifact.ErrNotFound) {
				continue // not made yet: the format makes it on first use
			}
			if err != nil {
				return nil, err
			}
			if a.Size > maxSealedFile {
				return nil, fmt.Errorf("sealed file %s of %s is %d bytes", sf.Path, g.Name, a.Size)
			}
			rc, err := s.blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
			if err != nil {
				return nil, err
			}
			b, err := io.ReadAll(io.LimitReader(rc, maxSealedFile))
			_ = rc.Close()
			if err != nil {
				return nil, err
			}
			plain, err := box.Open(string(b))
			if err != nil {
				return nil, fmt.Errorf("open sealed file %s of %s: %w", sf.Path, g.Name, err)
			}
			if err := add(MaterialFile, sf.Path, []byte(plain)); err != nil {
				return nil, err
			}
		}
	}
	return doc, nil
}
