// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"golang.org/x/mod/sumdb/tlog"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// A remote proxying a checksum database keeps one tree head for it, the largest signed tree note it has seen and
// proved consistent with the previous one, and serves every lookup and /latest with it. Lookups cached at
// different times each carry the tree of their own fetch, and a client merging two trees needs tiles of the
// larger one that no client may have asked for: with the upstream cut off, it could not verify. With one tree,
// it needs only that tree's tiles, which the client the tree was first served to fetched, and the tiles that
// prove each older head consistent with it, which the remote fetches itself when it moves its head forward.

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
}

func (d *sumdbRemote) path(p string) string { return dirSumdb + "/" + d.name + "/" + p }

// cached returns the database's response at p (lookup/..., latest, tile/...), cached: full tiles for good, others
// for the metadata TTL.
func (d *sumdbRemote) cached(ctx context.Context, p string) (*artifact.Artifact, error) {
	ttl := metadataTTL(d.rp)
	if fullTileRE.MatchString(p) {
		ttl = permanent
	}
	return d.h.cachedFrom(ctx, d.rp, d.up, d.path(p), d.scheme+"://"+d.name+"/"+p, ttl, maxMeta,
		artifact.PutOptions{ContentType: "application/octet-stream"})
}

// get is cached, read.
func (d *sumdbRemote) get(ctx context.Context, p string) ([]byte, error) {
	a, err := d.cached(ctx, p)
	if err != nil {
		return nil, err
	}
	return d.h.read(ctx, a, maxMeta)
}

// lookup serves a record with the remote's tree head when the head contains it, else with the note it came with.
func (d *sumdbRemote) lookup(ctx context.Context, p string) ([]byte, error) {
	body, err := d.get(ctx, p)
	if err != nil {
		return nil, err
	}
	id, _, note, err := tlog.ParseRecord(body)
	if err != nil {
		return body, nil // not a record the go command could use either; passed through as is
	}
	d.advance(ctx, note)
	if head, tree, _, err := d.head(ctx, d.h.svc.Artifacts); err == nil && head != nil && id < tree.N {
		return append(body[:len(body)-len(note):len(body)-len(note)], head...), nil
	}
	return body, nil
}

// latest serves the remote's tree head, moved forward to the upstream's latest when that is newer.
func (d *sumdbRemote) latest(ctx context.Context) ([]byte, error) {
	body, err := d.get(ctx, "latest")
	if err == nil {
		d.advance(ctx, body)
	}
	if head, _, _, herr := d.head(ctx, d.h.svc.Artifacts); herr == nil && head != nil {
		return head, nil
	}
	return body, err
}

// head returns the stored tree head, its tree and digest, or nil if there is none.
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
	t, ok := noteTree(b)
	if !ok {
		return nil, tlog.Tree{}, "", fmt.Errorf("stored tree head %s is malformed", a.Path)
	}
	return b, t, a.Digest, nil
}

// advance moves the tree head forward to note's tree, once that tree is proved to contain the current head's.
// It never moves the head back, and gives up (keeping the head) when the proof cannot be fetched or fails.
func (d *sumdbRemote) advance(ctx context.Context, note []byte) {
	tree, ok := noteTree(note)
	if !ok {
		return
	}
	store := d.h.svc.Artifacts
	for range 3 { // another request may move the head meanwhile; then check against the new one
		_, cur, digest, err := d.head(ctx, store)
		if err != nil || (digest != "" && cur.N >= tree.N) {
			return
		}
		if digest != "" {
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
			u, err := store.Blobs().Ingest(ctx, bytes.NewReader(note), blob.Expect{Size: int64(len(note)), MaxSize: maxMeta})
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

// noteTree returns the tree of a signed tree note, without checking its signatures (clients do).
func noteTree(note []byte) (tlog.Tree, bool) {
	i := bytes.Index(note, []byte("\n\n"))
	if i < 0 {
		return tlog.Tree{}, false
	}
	t, err := tlog.ParseTree(note[:i+1])
	return t, err == nil
}
