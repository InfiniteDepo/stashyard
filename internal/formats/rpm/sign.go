// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// errNoKey means repository metadata cannot be signed: signing keys derive from the secrets key.
var errNoKey = errors.New("signing RPM repositories needs a secrets key (secrets.key / STASHYARD_SECRETS_KEY)")

// seedReader is a deterministic byte stream: SHA-256 of a seed and a counter. Key generation and signing read it,
// so every node derives the same key and signatures.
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
	e, err := openpgp.NewEntity("Stashyard RPM repository "+name, "", "", cfg)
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

// signRepomd returns the armored detached signature (repomd.xml.asc) of a repomd.xml, made at a set time with
// randomness derived from the key and the document, so that every node produces the same bytes.
func signRepomd(e *openpgp.Entity, doc []byte, at time.Time) ([]byte, error) {
	seed := sha256.New()
	seed.Write(e.PrimaryKey.Fingerprint)
	seed.Write(doc)
	cfg := &packet.Config{DefaultHash: crypto.SHA512, Time: func() time.Time { return at }, Rand: &seedReader{seed: seed.Sum(nil)}}
	var b bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&b, e, bytes.NewReader(doc), cfg); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// armoredKey is a key's armored public part (repomd.xml.key, for dnf's gpgkey).
func armoredKey(e *openpgp.Entity) ([]byte, error) {
	var b bytes.Buffer
	aw, err := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err != nil {
		return nil, err
	}
	if err := e.Serialize(aw); err != nil {
		return nil, err
	}
	if err := aw.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// readKeyring reads an OpenPGP public keyring, armored or binary.
func readKeyring(b []byte) (openpgp.EntityList, error) {
	keys, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(b))
	if err != nil {
		keys, err = openpgp.ReadKeyRing(bytes.NewReader(b))
	}
	if err != nil || len(keys) == 0 {
		return nil, errors.New("not an OpenPGP public keyring (binary or armored)")
	}
	return keys, nil
}

// checkSignature verifies a detached signature (armored or binary) of doc against a keyring.
func checkSignature(keys openpgp.EntityList, doc, sig []byte) error {
	if _, err := openpgp.CheckArmoredDetachedSignature(keys, bytes.NewReader(doc), bytes.NewReader(sig), nil); err != nil {
		if _, err2 := openpgp.CheckDetachedSignature(keys, bytes.NewReader(doc), bytes.NewReader(sig), nil); err2 != nil {
			return fmt.Errorf("repomd.xml does not verify against the trusted keyring: %w", err)
		}
	}
	return nil
}
