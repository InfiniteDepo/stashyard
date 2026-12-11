// SPDX-License-Identifier: Apache-2.0

// Package secret encrypts secrets stored in the database, such as upstream registry credentials, with envelope
// encryption: each value gets its own random data key, and the data key is encrypted with the configured master
// key. Rotating the master key means re-wrapping data keys, not re-encrypting values.
package secret

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

const version = "v1"

// ErrNoKey is returned when a secret must be stored but no master key is configured.
var ErrNoKey = errors.New("secret: no encryption key configured (set secrets.key / STASHYARD_SECRETS_KEY)")

// Box seals and opens secrets with a master key.
type Box struct {
	master cipher.AEAD
	derive []byte // HMAC key for DeriveKey, itself derived from the master key
}

// NewBox returns a Box for a base64-encoded 32-byte key. An empty key returns a Box that refuses to seal, so
// installs without a key cannot store credentials in plaintext by accident.
func NewBox(b64Key string) (*Box, error) {
	if b64Key == "" {
		return &Box{}, nil
	}
	key, err := base64.StdEncoding.DecodeString(b64Key)
	if err != nil || len(key) != 32 {
		return nil, errors.New("secret: key must be 32 bytes, base64-encoded (e.g. `openssl rand -base64 32`)")
	}
	aead, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	d := hmac.New(sha256.New, key)
	d.Write([]byte("stashyard derive root v1"))
	return &Box{master: aead, derive: d.Sum(nil)}, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// DeriveKey returns a 32-byte key for purpose, derived from the master key, or nil if there is no master key.
// Every node derives the same key, so it can sign values that any node verifies.
func (b *Box) DeriveKey(purpose string) []byte {
	if b.master == nil {
		return nil
	}
	m := hmac.New(sha256.New, b.derive)
	m.Write([]byte("stashyard derive v1\x00" + purpose))
	return m.Sum(nil)
}

// Enabled reports whether a master key is configured.
func (b *Box) Enabled() bool { return b.master != nil }

// Seal encrypts plaintext. The result is "v1:<wrapped data key>:<ciphertext>", both parts base64.
func (b *Box) Seal(plaintext string) (string, error) {
	if b.master == nil {
		return "", ErrNoKey
	}
	dataKey := make([]byte, 32)
	if _, err := rand.Read(dataKey); err != nil {
		return "", err
	}
	wrapped := seal(b.master, dataKey)
	aead, err := newGCM(dataKey)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return version + ":" + enc.EncodeToString(wrapped) + ":" + enc.EncodeToString(seal(aead, []byte(plaintext))), nil
}

// Open decrypts a value produced by Seal.
func (b *Box) Open(sealed string) (string, error) {
	if b.master == nil {
		return "", ErrNoKey
	}
	parts := strings.Split(sealed, ":")
	if len(parts) != 3 || parts[0] != version {
		return "", errors.New("secret: unrecognised sealed value")
	}
	enc := base64.RawStdEncoding
	wrapped, err1 := enc.DecodeString(parts[1])
	ct, err2 := enc.DecodeString(parts[2])
	if err1 != nil || err2 != nil {
		return "", errors.New("secret: malformed sealed value")
	}
	dataKey, err := open(b.master, wrapped)
	if err != nil {
		return "", fmt.Errorf("secret: unwrap data key (wrong master key?): %w", err)
	}
	aead, err := newGCM(dataKey)
	if err != nil {
		return "", err
	}
	pt, err := open(aead, ct)
	if err != nil {
		return "", fmt.Errorf("secret: decrypt: %w", err)
	}
	return string(pt), nil
}

func seal(aead cipher.AEAD, pt []byte) []byte {
	nonce := make([]byte, aead.NonceSize())
	_, _ = rand.Read(nonce)
	return aead.Seal(nonce, nonce, pt, nil)
}

func open(aead cipher.AEAD, ct []byte) ([]byte, error) {
	if len(ct) < aead.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	return aead.Open(nil, ct[:aead.NonceSize()], ct[aead.NonceSize():], nil)
}
