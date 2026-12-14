// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

// sealInfo is the HKDF info of the subkey that seals values crossing sites (signing material). It is versioned, and
// other purposes get their own info, so no two purposes share a key.
const sealInfo = "stashyard/replication/v1/seal"

// linkKeySize is the size of a link key, in bytes.
const linkKeySize = 32

// Kinds of signing material.
const (
	// MaterialFile is a format's sealed file (format.Sealer), such as an apk repository's signing key.
	MaterialFile = "file"
	// MaterialSeed is the seed a format derives a repository's signing key from (format.Seeder): apt and rpm.
	MaterialSeed = "seed"
)

// A link key is a random 32-byte key a pair of sites shares (ADR 0018): the home makes it when the peer is created and
// shows it once, and the operator enters it at the replica. Each site stores it sealed with its own secrets key
// (replication_peers.sealed_link_key). It never crosses the wire: values sealed with a subkey of it do. During a
// rotation a site also holds the next link key (sealed_next_link_key): the home seals with the current one until
// the rotation is finished, and a replica tries the current key, then the next.

// newLinkKey returns a new link key, in the form it is shown and entered: standard base64.
func newLinkKey() string {
	b := make([]byte, linkKeySize)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return base64.StdEncoding.EncodeToString(b)
}

// parseLinkKey checks a link key as entered: the standard base64 (with or without padding) of 32 bytes, such as
// `openssl rand -base64 32` prints. It returns the key in its canonical form.
func parseLinkKey(v string) (string, error) {
	v = strings.TrimSpace(v)
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(v)
	}
	if err != nil || len(b) != linkKeySize {
		return "", invalid("a link key is 32 random bytes in base64, as the home showed it (or `openssl rand -base64 32` made it)")
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// sealKey derives the subkey that seals values of one feed: HKDF-SHA256 of the link key, salted with the feed's ID.
func sealKey(linkKey, feedID string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(linkKey)
	if err != nil || len(b) != linkKeySize {
		return nil, errors.New("replication: malformed link key")
	}
	return hkdf.Key(sha256.New, b, []byte(feedID), sealInfo, 32)
}

// homeIdentity is what a replica takes from its home's signing document along with the sealed material, and derives
// keys, their names and creation times from: it is bound to the material too, so it cannot be changed in transit.
type homeIdentity struct {
	ID        int64
	Name      string
	Format    string
	CreatedAt time.Time
}

// sealAAD binds a sealed value to its repository, its kind and path, the epoch of the feed it was served from and
// the home's identity of the repository, so it cannot be replayed into another repository, slot or epoch, nor served
// with another identity. Each field is length-prefixed.
func sealAAD(repoUID, kind, path string, epoch int64, home homeIdentity) []byte {
	var b strings.Builder
	b.WriteString(sealInfo)
	for _, f := range []string{repoUID, kind, path, strconv.FormatInt(epoch, 10), strconv.FormatInt(home.ID, 10),
		home.Name, home.Format, home.CreatedAt.UTC().Format(time.RFC3339Nano)} {
		b.WriteString("\x00" + strconv.Itoa(len(f)) + ":" + f)
	}
	return []byte(b.String())
}

// sealLink seals plaintext with AES-256-GCM under key and a random nonce: base64 of the nonce and the ciphertext.
func sealLink(key, aad, plaintext []byte) (string, error) {
	aead, err := linkAEAD(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, plaintext, aad)), nil
}

// errLinkOpen means a sealed value did not open: the sites hold different link keys, or the value belongs to
// another repository, path or feed, or was changed.
var errLinkOpen = errors.New("replication: the home's signing material does not open with this site's link key for the peer; " +
	"enter the link key the home showed for this site (stashyard admin replication link-key)")

// openLink opens a value sealLink sealed.
func openLink(key, aad []byte, sealed string) ([]byte, error) {
	aead, err := linkAEAD(key)
	if err != nil {
		return nil, err
	}
	b, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(b) < aead.NonceSize() {
		return nil, errLinkOpen
	}
	pt, err := aead.Open(nil, b[:aead.NonceSize()], b[aead.NonceSize():], aad)
	if err != nil {
		return nil, errLinkOpen
	}
	return pt, nil
}

func linkAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
