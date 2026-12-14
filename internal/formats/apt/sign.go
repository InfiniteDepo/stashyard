// SPDX-License-Identifier: Apache-2.0

package apt

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// errNoKey means release files cannot be signed: signing keys derive from the secrets key.
var errNoKey = errors.New("signing apt repositories needs a secrets key (secrets.key / STASHYARD_SECRETS_KEY)")

// seedReader is a deterministic byte stream: SHA-256 of a seed and a counter. Key generation reads it, so every
// node derives the same key from the same seed.
type seedReader struct {
	seed []byte
	n    uint64
	buf  []byte
}

func (s *seedReader) Read(p []byte) (int, error) {
	for len(s.buf) < len(p) {
		var ctr [8]byte
		binary.BigEndian.PutUint64(ctr[:], s.n)
		s.n++
		sum := sha256.Sum256(append(append([]byte{}, s.seed...), ctr[:]...))
		s.buf = append(s.buf, sum[:]...)
	}
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	return n, nil
}

// seedPath holds, at a replica, its home's signing seed (format.Seeder), sealed with the secrets key.
const seedPath = dirMeta + "/signing-seed"

// signingKey returns the repository's OpenPGP key: Ed25519, derived from the secrets key and the repository's
// identity, created at the repository's creation time, so every node has the same key without storing it.
// Changing the secrets key changes it. A replica signs with its home's key, from the seed replicated to it.
func (h *handler) signingKey(ctx context.Context, rp *repo.Repository) (*openpgp.Entity, error) {
	var (
		seed     []byte
		name         = rp.Name
		created      = rp.CreatedAt
		cacheKey any = rp.ID
	)
	if rp.IsReplica() {
		ss, digest, err := h.replicaSeed(ctx, rp)
		if err != nil {
			return nil, err
		}
		seed, name, created, cacheKey = ss.Seed, ss.Name, ss.CreatedAt, digest
	}
	if e, ok := h.keys.Load(cacheKey); ok {
		return e.(*openpgp.Entity), nil
	}
	if seed == nil {
		if seed = h.svc.Repos.Box().DeriveKey(format.SigningSeedPurpose(Name, rp.ID, rp.CreatedAt)); seed == nil {
			return nil, errNoKey
		}
	}
	created = created.UTC().Truncate(time.Second)
	cfg := &packet.Config{Rand: &seedReader{seed: seed}, Time: func() time.Time { return created },
		Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519, DefaultHash: crypto.SHA512}
	e, err := openpgp.NewEntity("Stashyard apt repository "+name, "", "", cfg)
	if err != nil {
		return nil, fmt.Errorf("derive signing key: %w", err)
	}
	h.keys.Store(cacheKey, e)
	return e, nil
}

// replicaSeed reads a replica's copy of its home's signing seed, and the digest of the file that holds it.
func (h *handler) replicaSeed(ctx context.Context, rp *repo.Repository) (*format.SigningSeed, string, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, seedPath)
	if errors.Is(err, artifact.ErrNotFound) {
		return nil, "", format.ErrNotReplicated
	}
	if err != nil {
		return nil, "", err
	}
	b, err := h.readArtifact(ctx, a, 1<<16)
	if err != nil {
		return nil, "", err
	}
	ss, err := format.ParseSigningSeed(h.svc.Repos.Box(), b)
	return ss, a.Digest, err
}

// label is the name a repository signs its indexes as: a replica's is its home's.
func label(rp *repo.Repository) string {
	if rp.IsReplica() {
		return rp.Local.Replica.HomeRepository(rp.Name)
	}
	return rp.Name
}

// signConfig signs at a set time, with randomness (the signature salt) derived from the key and the content, so
// that every node produces the same signature for the same Release.
func signConfig(e *openpgp.Entity, release []byte, at time.Time) *packet.Config {
	seed := sha256.New()
	seed.Write(e.PrimaryKey.Fingerprint)
	seed.Write(release)
	return &packet.Config{DefaultHash: crypto.SHA512, Time: func() time.Time { return at }, Rand: &seedReader{seed: seed.Sum(nil)}}
}

// sign returns the clearsigned InRelease and the detached, armored Release.gpg of a Release file, signed at the
// Release's date so that every node produces the same bytes.
func sign(e *openpgp.Entity, release []byte, at time.Time) (inRelease, releaseGPG []byte, err error) {
	var in bytes.Buffer
	w, err := clearsign.Encode(&in, e.PrivateKey, signConfig(e, release, at))
	if err != nil {
		return nil, nil, err
	}
	if _, err := w.Write(release); err != nil {
		return nil, nil, err
	}
	if err := w.Close(); err != nil {
		return nil, nil, err
	}
	var det bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&det, e, bytes.NewReader(release), signConfig(e, release, at)); err != nil {
		return nil, nil, err
	}
	return in.Bytes(), det.Bytes(), nil
}

// key serves the repository's public signing key, binary (key.gpg, for signed-by) or armored (key.asc).
func (h *handler) key(w http.ResponseWriter, r *http.Request, rp *repo.Repository, armored bool) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind == repo.Remote {
		h.fail(w, fmt.Errorf("%w: a remote repository passes the upstream's signatures through; use the upstream's key", httpx.ErrNotFound))
		return
	}
	e, err := h.signingKey(r.Context(), rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	var b bytes.Buffer
	ct := "application/pgp-keys"
	if armored {
		aw, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
		if err == nil {
			if err = e.Serialize(aw); err == nil {
				err = aw.Close()
			}
		}
		if err != nil {
			h.fail(w, err)
			return
		}
	} else if err := e.Serialize(&b); err != nil {
		h.fail(w, err)
		return
	}
	serveDoc(w, r, b.Bytes(), ct)
}
