// SPDX-License-Identifier: Apache-2.0

// Package secret encrypts secrets stored in the database, such as upstream registry credentials, with envelope
// encryption: each value gets its own random data key, and the data key is encrypted (wrapped) with a master key.
// Rotating the master key means re-wrapping data keys, not re-encrypting values: a Box has one current key, which
// seals every new value, and any number of previous keys, which only open values sealed with them. Rewrap moves a
// value to the current key (stashyard admin rewrap does it for every stored value).
//
// A sealed value names the master key that wrapped its data key: "v2:<key ID>:<wrapped data key>:<ciphertext>".
// A key's ID is derived from the key itself (KeyID, an HMAC keyed with it), so it needs no configuration and is the
// same on every node. The wrapped data key is authenticated together with "v2:<key ID>", so a value cannot be
// relabelled with another key's ID.
// Values sealed before key IDs were recorded, "v1:<wrapped data key>:<ciphertext>", are opened with whichever
// configured key unwraps them, the current key first.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	versionV1 = "v1" // v1:<wrapped>:<ciphertext>, without a key ID
	versionV2 = "v2" // v2:<key ID>:<wrapped>:<ciphertext>
)

// ErrNoKey is returned when a secret must be stored but no master key is configured.
var ErrNoKey = errors.New("secret: no encryption key configured (set secrets.key / STASHYARD_SECRETS_KEY)")

// ErrUnknownKey matches an UnknownKeyError.
var ErrUnknownKey = errors.New("secret: sealed with a master key that is not configured")

// UnknownKeyError is returned for a value sealed with a master key this Box does not have.
type UnknownKeyError struct {
	// KeyID is the ID of the key the value names; empty for a value sealed before key IDs were recorded, which no
	// configured key opens.
	KeyID string
}

func (e *UnknownKeyError) Error() string {
	if e.KeyID == "" {
		return "secret: sealed with a master key that is not configured (the value predates key IDs, so its key " +
			"has no ID); add the key it was sealed with to secrets.previousKeys (STASHYARD_SECRETS_PREVIOUS_KEYS)"
	}
	return fmt.Sprintf("secret: sealed with master key %s, which is not configured; add that key to "+
		"secrets.previousKeys (STASHYARD_SECRETS_PREVIOUS_KEYS)", e.KeyID)
}

// Is makes errors.Is(err, ErrUnknownKey) true.
func (e *UnknownKeyError) Is(target error) bool { return target == ErrUnknownKey }

// Keys are the master keys of a Box, each base64-encoded 32 bytes.
type Keys struct {
	// Current seals new values. Empty: the Box refuses to seal, and opens nothing.
	Current string
	// Previous keys only open values sealed with them, until they are re-wrapped.
	Previous []string
	// Derivation, if set, is the derivation root (DerivationRoot of an earlier master key, 32 bytes base64) that
	// DeriveKey derives from instead of the current key's, so derived keys (signing keys, short-lived tokens)
	// survive a rotation of the master key. A configured master key given here is still accepted, as the root
	// derived from it (LegacyDerivation reports it).
	Derivation string
}

// masterKey is one configured master key.
type masterKey struct {
	id   string
	raw  []byte
	aead cipher.AEAD
}

// Box seals and opens secrets with master keys.
type Box struct {
	current *masterKey
	keys    map[string]*masterKey // every configured key by ID, the current one included
	order   []*masterKey          // the current key, then the previous ones: the order a v1 value is tried in
	derive  []byte                // the derivation root: HMAC key for DeriveKey
	// alt is the other reading of Keys.Derivation (as a master key when it is read as a root), for
	// UseAltDerivation; nil without Keys.Derivation.
	alt    []byte
	legacy bool // Keys.Derivation was a master key
}

// NewBox returns a Box with one master key, base64-encoded 32 bytes. An empty key returns a Box that refuses to
// seal, so installs without a key cannot store credentials in plaintext by accident.
func NewBox(b64Key string) (*Box, error) { return New(Keys{Current: b64Key}) }

// New returns a Box with a current key and previous keys. Previous keys that repeat the current one, or each
// other, are ignored.
func New(k Keys) (*Box, error) {
	if k.Current == "" {
		if len(k.Previous) > 0 || k.Derivation != "" {
			return nil, errors.New("secret: previous keys and a derivation key need a current key (secrets.key)")
		}
		return &Box{}, nil
	}
	raw, err := decodeKey(k.Current)
	if err != nil {
		return nil, err
	}
	cur, err := newMasterKey(raw)
	if err != nil {
		return nil, err
	}
	b := &Box{current: cur, keys: map[string]*masterKey{cur.id: cur}, order: []*masterKey{cur}}
	for i, p := range k.Previous {
		raw, err := decodeKey(p)
		if err != nil {
			return nil, fmt.Errorf("previous key %d: %w", i+1, err)
		}
		mk, err := newMasterKey(raw)
		if err != nil {
			return nil, err
		}
		if other, dup := b.keys[mk.id]; dup {
			if !hmac.Equal(other.raw, mk.raw) {
				return nil, fmt.Errorf("previous key %d: its key ID %s is the same as another key's; generate a new key", i+1, mk.id)
			}
			continue
		}
		b.keys[mk.id] = mk
		b.order = append(b.order, mk)
	}
	b.derive = DerivationRootOf(raw)
	if k.Derivation != "" {
		d, err := decodeKey(k.Derivation)
		if err != nil {
			return nil, fmt.Errorf("derivation key: %w", err)
		}
		b.derive, b.alt = d, DerivationRootOf(d)
		for _, mk := range b.order {
			if hmac.Equal(mk.raw, d) {
				b.derive, b.alt, b.legacy = DerivationRootOf(d), d, true
			}
		}
	}
	return b, nil
}

func decodeKey(b64 string) ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(key) != 32 {
		return nil, errors.New("secret: key must be 32 bytes, base64-encoded (e.g. `openssl rand -base64 32`)")
	}
	return key, nil
}

func newMasterKey(raw []byte) (*masterKey, error) {
	aead, err := newGCM(raw)
	if err != nil {
		return nil, err
	}
	return &masterKey{id: keyID(raw), raw: raw, aead: aead}, nil
}

// keyID is the first 8 hex digits of an HMAC keyed with the key: enough to tell an operator's few keys apart, and
// nothing about the key.
func keyID(raw []byte) string {
	m := hmac.New(sha256.New, raw)
	m.Write([]byte("stashyard master key id v1"))
	return hex.EncodeToString(m.Sum(nil))[:8]
}

// KeyID returns the ID of a base64-encoded master key, as sealed values and error messages name it.
func KeyID(b64Key string) (string, error) {
	raw, err := decodeKey(b64Key)
	if err != nil {
		return "", err
	}
	return keyID(raw), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// DerivationRootOf returns the derivation root of a raw master key: the HMAC key DeriveKey uses.
func DerivationRootOf(raw []byte) []byte {
	d := hmac.New(sha256.New, raw)
	d.Write([]byte("stashyard derive root v1"))
	return d.Sum(nil)
}

// DerivationRoot returns the derivation root of a base64-encoded master key, base64-encoded, for
// secrets.derivationKey: it keeps the keys derived from that master key without keeping the key itself.
func DerivationRoot(b64Key string) (string, error) {
	raw, err := decodeKey(b64Key)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(DerivationRootOf(raw)), nil
}

// LegacyDerivation reports whether Keys.Derivation was a master key rather than a derivation root.
func (b *Box) LegacyDerivation() bool { return b.legacy }

// DerivationFingerprint identifies the derivation root, without revealing it: 16 hex digits of an HMAC keyed with
// it. "" without a master key.
func (b *Box) DerivationFingerprint() string { return fingerprint(b.derive) }

// AltDerivationFingerprint is DerivationFingerprint for the other reading of Keys.Derivation ("" if none).
func (b *Box) AltDerivationFingerprint() string { return fingerprint(b.alt) }

// UseAltDerivation switches to the other reading of Keys.Derivation: as a master key if it was read as a root, as
// a root if it was read as a master key.
func (b *Box) UseAltDerivation() {
	if b.alt != nil {
		b.derive, b.alt, b.legacy = b.alt, b.derive, !b.legacy
	}
}

func fingerprint(root []byte) string {
	if root == nil {
		return ""
	}
	m := hmac.New(sha256.New, root)
	m.Write([]byte("stashyard derivation fingerprint v1"))
	return hex.EncodeToString(m.Sum(nil))[:16]
}

// DeriveKey returns a 32-byte key for purpose, derived from the derivation root (Keys.Derivation, or else the
// current master key's), or nil if there is no master key. Every node derives the same key, so it can sign values
// that any node verifies.
func (b *Box) DeriveKey(purpose string) []byte {
	if b.current == nil {
		return nil
	}
	m := hmac.New(sha256.New, b.derive)
	m.Write([]byte("stashyard derive v1\x00" + purpose))
	return m.Sum(nil)
}

// Enabled reports whether a master key is configured.
func (b *Box) Enabled() bool { return b.current != nil }

// CurrentKeyID returns the ID of the current master key ("" without one).
func (b *Box) CurrentKeyID() string {
	if b.current == nil {
		return ""
	}
	return b.current.id
}

// PreviousKeyIDs returns the IDs of the previous master keys, in the order they were configured.
func (b *Box) PreviousKeyIDs() []string {
	var ids []string
	for _, k := range b.order[min(1, len(b.order)):] {
		ids = append(ids, k.id)
	}
	return ids
}

// HasKey reports whether the master key with the given ID is configured.
func (b *Box) HasKey(id string) bool {
	_, ok := b.keys[id]
	return ok
}

// Seal encrypts plaintext with a new data key wrapped by the current master key. The result is
// "v2:<key ID>:<wrapped data key>:<ciphertext>", both last parts base64.
func (b *Box) Seal(plaintext string) (string, error) {
	if b.current == nil {
		return "", ErrNoKey
	}
	dataKey := make([]byte, 32)
	if _, err := rand.Read(dataKey); err != nil {
		return "", err
	}
	aead, err := newGCM(dataKey)
	if err != nil {
		return "", err
	}
	return b.format(b.wrap(dataKey), seal(aead, []byte(plaintext), nil)), nil
}

// wrap wraps a data key with the current key, authenticated with "v2:<key ID>".
func (b *Box) wrap(dataKey []byte) []byte {
	return seal(b.current.aead, dataKey, []byte(versionV2+":"+b.current.id))
}

func (b *Box) format(wrapped, ct []byte) string {
	enc := base64.RawStdEncoding
	return versionV2 + ":" + b.current.id + ":" + enc.EncodeToString(wrapped) + ":" + enc.EncodeToString(ct)
}

// parsed is a sealed value taken apart.
type parsed struct {
	keyID       string // "" for v1
	wrapped, ct []byte
}

func parse(sealed string) (parsed, error) {
	parts := strings.Split(sealed, ":")
	var p parsed
	var w, c string
	switch {
	case len(parts) == 3 && parts[0] == versionV1:
		w, c = parts[1], parts[2]
	case len(parts) == 4 && parts[0] == versionV2:
		if !validID(parts[1]) {
			return p, errors.New("secret: malformed sealed value")
		}
		p.keyID, w, c = parts[1], parts[2], parts[3]
	default:
		return p, errors.New("secret: unrecognised sealed value")
	}
	enc := base64.RawStdEncoding
	var err1, err2 error
	p.wrapped, err1 = enc.DecodeString(w)
	p.ct, err2 = enc.DecodeString(c)
	if err1 != nil || err2 != nil {
		return p, errors.New("secret: malformed sealed value")
	}
	return p, nil
}

func validID(id string) bool {
	if len(id) != 8 {
		return false
	}
	for _, c := range id {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// unwrap returns the value's data key and the master key that wrapped it.
func (b *Box) unwrap(p parsed) ([]byte, *masterKey, error) {
	if p.keyID != "" {
		k, ok := b.keys[p.keyID]
		if !ok {
			return nil, nil, &UnknownKeyError{KeyID: p.keyID}
		}
		dk, err := open(k.aead, p.wrapped, []byte(versionV2+":"+k.id))
		if err != nil {
			return nil, nil, fmt.Errorf("secret: unwrap data key with master key %s: %w", k.id, err)
		}
		return dk, k, nil
	}
	// A v1 value: GCM's authentication tells which key wrapped it.
	for _, k := range b.order {
		if dk, err := open(k.aead, p.wrapped, nil); err == nil {
			return dk, k, nil
		}
	}
	return nil, nil, &UnknownKeyError{}
}

// Open decrypts a value produced by Seal, with the master key it names (or, for a v1 value, whichever configured
// key unwraps it). A value sealed with a key that is not configured fails with an UnknownKeyError.
func (b *Box) Open(sealed string) (string, error) {
	if b.current == nil {
		return "", ErrNoKey
	}
	p, err := parse(sealed)
	if err != nil {
		return "", err
	}
	dataKey, _, err := b.unwrap(p)
	if err != nil {
		return "", err
	}
	aead, err := newGCM(dataKey)
	if err != nil {
		return "", err
	}
	pt, err := open(aead, p.ct, nil)
	if err != nil {
		return "", fmt.Errorf("secret: decrypt: %w", err)
	}
	return string(pt), nil
}

// KeyOf returns the ID of the master key a sealed value was sealed with: the ID a v2 value names (configured or
// not), or the configured key that unwraps a v1 value (an UnknownKeyError if none does).
func (b *Box) KeyOf(sealed string) (string, error) {
	p, err := parse(sealed)
	if err != nil {
		return "", err
	}
	if p.keyID != "" {
		return p.keyID, nil
	}
	_, k, err := b.unwrap(p)
	if err != nil {
		return "", err
	}
	return k.id, nil
}

// Rewrap returns sealed with its data key wrapped by the current master key, and whether that changed it. The
// ciphertext is kept: the plaintext is never decrypted. A v2 value on the current key is returned as it is; a v1
// value is always rewritten, so that it records its key's ID.
func (b *Box) Rewrap(sealed string) (string, bool, error) {
	if b.current == nil {
		return "", false, ErrNoKey
	}
	p, err := parse(sealed)
	if err != nil {
		return "", false, err
	}
	if p.keyID == b.current.id {
		return sealed, false, nil
	}
	dataKey, _, err := b.unwrap(p)
	if err != nil {
		return "", false, err
	}
	return b.format(b.wrap(dataKey), p.ct), true, nil
}

// Upgrade returns sealed re-wrapped with the current key if it can be, else sealed unchanged. Code that writes a
// stored sealed value back (an update that keeps a secret) uses it, so writes always leave values on the current
// key.
func (b *Box) Upgrade(sealed string) string {
	if b == nil || sealed == "" {
		return sealed
	}
	if s, changed, err := b.Rewrap(sealed); err == nil && changed {
		return s
	}
	return sealed
}

func seal(aead cipher.AEAD, pt, aad []byte) []byte {
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	return aead.Seal(nonce, nonce, pt, aad)
}

func open(aead cipher.AEAD, ct, aad []byte) ([]byte, error) {
	if len(ct) < aead.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	return aead.Open(nil, ct[:aead.NonceSize()], ct[aead.NonceSize():], aad)
}
