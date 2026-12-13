// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// A remote proxying a checksum database whose key it knows keeps one tree head for it, the largest signed tree
// note it has verified and proved consistent with the previous one, and serves every lookup and /latest with it.
// Lookups cached at different times each carry the tree of their own fetch, and a client merging two trees needs
// tiles of the larger one that no client may have asked for: with the upstream cut off, it could not verify.
// With one tree, a client needs only the tiles proving each record in that tree, which the remote reads through
// its cache before serving the record, and the remote reads the tiles proving each older head consistent with
// the new one when it moves its head forward. A database without a known key is passed through as is.

// sumdbKeys are the verifier keys of the databases every remote knows. sum.golang.org also signs with an
// ML-DSA-44 key the go command requires since Go 1.27.5; its Ed25519 key, in use since Go 1.13, suffices to
// authenticate a tree note here.
var sumdbKeys = map[string]string{
	defaultSumdb: "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8",
}

// sumdbHeadFile is where a remote stores a database's tree head, beside its cached responses (no checksum database
// path is "head").
const sumdbHeadFile = "head"

// sumdbTileHeight is the tile height of sum.golang.org and the go command's default.
const sumdbTileHeight = 8

// sumdbRemote is a checksum database proxied by a remote repository.
type sumdbRemote struct {
	h            *handler
	rp           *repo.Repository
	up           remote.Upstream
	name, scheme string
	verifiers    note.Verifiers // nil when the database's key is unknown
}

// newSumdbRemote returns the database name proxied by rp, with its verifier key: built in, or from
// remote.sumdbKeys (keys named after the database).
func newSumdbRemote(h *handler, rp *repo.Repository, up remote.Upstream, name, scheme string) *sumdbRemote {
	d := &sumdbRemote{h: h, rp: rp, up: up, name: name, scheme: scheme}
	keys := rp.Remote.SumdbKeys
	if k, ok := sumdbKeys[name]; ok {
		keys = append([]string{k}, keys...)
	}
	for _, k := range keys {
		if v, err := note.NewVerifier(k); err == nil && v.Name() == name {
			d.verifiers = note.VerifierList(v)
			break
		}
	}
	return d
}

// tree verifies a signed tree note and returns its tree.
func (d *sumdbRemote) tree(msg []byte) (tlog.Tree, error) {
	n, err := note.Open(msg, d.verifiers)
	if err != nil {
		return tlog.Tree{}, fmt.Errorf("checksum database %s: tree note: %w", d.name, err)
	}
	return tlog.ParseTree([]byte(n.Text))
}

func (d *sumdbRemote) path(p string) string { return dirSumdb + "/" + d.name + "/" + p }

// cached returns the database's response at p (lookup/..., latest, tile/...), cached: tiles for good (a tile,
// full or the first W hashes of a partial one, never changes in an append-only log), others for the metadata TTL.
func (d *sumdbRemote) cached(ctx context.Context, p string) (*artifact.Artifact, error) {
	ttl := metadataTTL(d.rp)
	var check func([]byte) error
	if strings.HasPrefix(p, "tile/") {
		ttl = permanent
		// A hash tile kept for good must hold its W hashes: anything else (an error page) would never be replaced.
		if t, err := tlog.ParseTilePath(p); err == nil && t.L >= 0 {
			check = func(b []byte) error {
				if len(b) != t.W*tlog.HashSize {
					return fmt.Errorf("a tile of %d hashes is %d bytes", t.W, len(b))
				}
				return nil
			}
		}
	}
	return d.h.cachedFrom(ctx, d.rp, d.up, d.path(p), d.scheme+"://"+d.name+"/"+p, ttl, maxMeta,
		artifact.PutOptions{ContentType: "application/octet-stream"}, check)
}

// get is cached, read.
func (d *sumdbRemote) get(ctx context.Context, p string) ([]byte, error) {
	a, err := d.cached(ctx, p)
	if err != nil {
		return nil, err
	}
	return d.h.read(ctx, a, maxMeta)
}

// lookup serves a record with the remote's tree head, once the record is proved to be in it (which caches the
// tiles a client needs to prove it too). It never serves another tree: when the head cannot hold the record, the
// lookup fails, and the client may retry.
func (d *sumdbRemote) lookup(ctx context.Context, p string) ([]byte, error) {
	body, err := d.get(ctx, p)
	if err != nil {
		return nil, err
	}
	if d.verifiers == nil {
		return body, nil
	}
	id, text, msg, err := tlog.ParseRecord(body)
	if err != nil {
		return body, nil // not a record the go command could use either; passed through as is
	}
	d.advance(ctx, msg)
	head, tree, _, err := d.head(ctx, d.h.svc.Artifacts)
	if err != nil {
		return nil, err
	}
	if head == nil || id >= tree.N {
		return nil, fmt.Errorf("%w: checksum database %s: no verified tree holds record %d", remote.ErrUpstream, d.name, id)
	}
	hashes, err := tlog.TileHashReader(tree, sumdbTiles{ctx, d}).ReadHashes([]int64{tlog.StoredHashIndex(0, id)})
	if err != nil {
		return nil, fmt.Errorf("%w: checksum database %s: proving record %d in tree %d: %w", remote.ErrUpstream, d.name, id, tree.N, err)
	}
	if hashes[0] != tlog.RecordHash(text) {
		return nil, fmt.Errorf("%w: checksum database %s: record %d is not the one in tree %d", remote.ErrUpstream, d.name, id, tree.N)
	}
	return append(body[:len(body)-len(msg):len(body)-len(msg)], head...), nil
}

// latest serves the remote's tree head, moved forward to the upstream's latest when that is newer.
func (d *sumdbRemote) latest(ctx context.Context) ([]byte, error) {
	body, err := d.get(ctx, "latest")
	if d.verifiers == nil {
		return body, err
	}
	if err == nil {
		d.advance(ctx, body)
	}
	head, _, _, herr := d.head(ctx, d.h.svc.Artifacts)
	switch {
	case herr != nil:
		return nil, herr
	case head != nil:
		return head, nil
	case err != nil:
		return nil, err
	}
	return nil, fmt.Errorf("%w: checksum database %s: no verified tree", remote.ErrUpstream, d.name)
}

// head returns the stored tree head, its tree and digest, or nil if there is none (or it no longer verifies, as
// after a change of key).
func (d *sumdbRemote) head(ctx context.Context, store *artifact.Store) ([]byte, tlog.Tree, string, error) {
	a, err := store.Get(ctx, d.rp.ID, d.path(sumdbHeadFile))
	if errors.Is(err, artifact.ErrNotFound) {
		return nil, tlog.Tree{}, "", nil
	}
	if err != nil {
		return nil, tlog.Tree{}, "", err
	}
	b, err := d.h.read(ctx, a, maxMeta)
	if err != nil {
		return nil, tlog.Tree{}, "", err
	}
	t, err := d.tree(b)
	if err != nil {
		return nil, tlog.Tree{}, a.Digest, nil
	}
	return b, t, a.Digest, nil
}

// advance moves the tree head forward to msg's tree, once msg is verified and its tree proved to contain the
// current head's. It never moves the head back, and gives up (keeping the head) when the proof cannot be fetched
// or fails.
func (d *sumdbRemote) advance(ctx context.Context, msg []byte) {
	tree, err := d.tree(msg)
	if err != nil {
		d.h.svc.Log.Warn("checksum database tree note rejected", "repo", d.rp.Name, "db", d.name, "err", err)
		return
	}
	store := d.h.svc.Artifacts
	for range 3 { // another request may move the head meanwhile; then check against the new one
		head, cur, digest, err := d.head(ctx, store)
		if err != nil {
			return
		}
		if head != nil && cur.N == tree.N && cur.Hash != tree.Hash {
			d.h.svc.Log.Error("checksum database fork: two signed trees of one size differ", "repo", d.rp.Name,
				"db", d.name, "size", tree.N)
			return
		}
		if head != nil && cur.N >= tree.N {
			return
		}
		if head != nil {
			if err := d.consistent(ctx, cur, tree); err != nil {
				d.h.svc.Log.Warn("checksum database tree head not moved forward", "repo", d.rp.Name, "db", d.name,
					"from", cur.N, "to", tree.N, "err", err)
				return
			}
		}
		// Under the cluster-wide lock: replace the head only if it is still the one checked against.
		done := func(ctx context.Context, conn db.Conn) (bool, error) {
			_, _, now, err := d.head(ctx, store.With(conn))
			return err != nil || now != digest, err
		}
		put := func(ctx context.Context, conn db.Conn) error {
			u, err := store.Blobs().Ingest(ctx, bytes.NewReader(msg), blob.Expect{Size: int64(len(msg)), MaxSize: maxMeta})
			if err != nil {
				return err
			}
			_, err = store.With(conn).Put(ctx, d.rp.ID, d.path(sumdbHeadFile), u,
				artifact.PutOptions{ContentType: "text/plain; charset=utf-8", Overwrite: true})
			return err
		}
		if err := d.h.svc.Fetcher.Once(ctx, d.rp.Name+"\x00"+d.path(sumdbHeadFile), done, put); err != nil {
			d.h.svc.Log.Warn("checksum database tree head not stored", "repo", d.rp.Name, "db", d.name, "err", err)
			return
		}
	}
}

// consistent checks that newer contains older, reading newer's tiles through the cache, as the go command does
// when it sees a newer tree. Those tiles (and newer's own edge) are then cached for clients verifying offline.
func (d *sumdbRemote) consistent(ctx context.Context, older, newer tlog.Tree) error {
	h, err := tlog.TreeHash(older.N, tlog.TileHashReader(newer, sumdbTiles{ctx, d}))
	if err != nil {
		return err
	}
	if h != older.Hash {
		return fmt.Errorf("tree %d does not contain tree %d: the database forked", newer.N, older.N)
	}
	return nil
}

// sumdbTiles reads a database's tiles through the remote's cache.
type sumdbTiles struct {
	ctx context.Context
	d   *sumdbRemote
}

func (sumdbTiles) Height() int { return sumdbTileHeight }

func (r sumdbTiles) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	out := make([][]byte, len(tiles))
	for i, t := range tiles {
		data, err := r.d.get(r.ctx, t.Path())
		if err != nil && t.W < 1<<t.H {
			// A partial tile the database no longer serves: the full one starts with it.
			full := t
			full.W = 1 << t.H
			if fd, ferr := r.d.get(r.ctx, full.Path()); ferr == nil && len(fd) == full.W*tlog.HashSize {
				data, err = fd[:t.W*tlog.HashSize], nil
			}
		}
		if err != nil {
			return nil, err
		}
		out[i] = data
	}
	return out, nil
}

func (sumdbTiles) SaveTiles([]tlog.Tile, [][]byte) {}
