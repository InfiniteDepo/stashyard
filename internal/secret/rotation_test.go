// SPDX-License-Identifier: Apache-2.0

package secret

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
)

func mustNew(t *testing.T, k Keys) *Box {
	t.Helper()
	b, err := New(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sealV1 seals the way releases before key IDs did: "v1:<wrapped>:<ciphertext>" with the current key, the data
// key wrapped without additional data.
func sealV1(t *testing.T, b *Box, plaintext string) string {
	t.Helper()
	dk := make([]byte, 32)
	_, _ = rand.Read(dk)
	aead, err := newGCM(dk)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawStdEncoding
	return "v1:" + enc.EncodeToString(seal(b.current.aead, dk, nil)) + ":" + enc.EncodeToString(seal(aead, []byte(plaintext), nil))
}

func TestSealNamesCurrentKey(t *testing.T) {
	k := newKey(t)
	b := mustNew(t, Keys{Current: k})
	id, err := KeyID(k)
	if err != nil || len(id) != 8 || id != b.CurrentKeyID() {
		t.Fatalf("KeyID = %q, %v; CurrentKeyID = %q", id, err, b.CurrentKeyID())
	}
	s, err := b.Seal("hunter2")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s, "v2:"+id+":") {
		t.Errorf("sealed value %q does not name key %s", s, id)
	}
	if got, err := b.KeyOf(s); err != nil || got != id {
		t.Errorf("KeyOf = %q, %v", got, err)
	}
	if _, changed, err := b.Rewrap(s); changed || err != nil {
		t.Errorf("Rewrap of a value on the current key: changed=%v err=%v", changed, err)
	}
}

func TestOpenWithPreviousKeyAndRewrap(t *testing.T) {
	oldKey, newK := newKey(t), newKey(t)
	old := mustNew(t, Keys{Current: oldKey})
	sealed, err := old.Seal("upstream-password")
	if err != nil {
		t.Fatal(err)
	}
	rotated := mustNew(t, Keys{Current: newK, Previous: []string{oldKey}})
	if got, err := rotated.Open(sealed); err != nil || got != "upstream-password" {
		t.Fatalf("Open with the key as a previous key = %q, %v", got, err)
	}
	if id, _ := rotated.KeyOf(sealed); id != old.CurrentKeyID() {
		t.Errorf("KeyOf = %q, want the old key %s", id, old.CurrentKeyID())
	}
	if !slices.Equal(rotated.PreviousKeyIDs(), []string{old.CurrentKeyID()}) {
		t.Errorf("PreviousKeyIDs = %v", rotated.PreviousKeyIDs())
	}

	re, changed, err := rotated.Rewrap(sealed)
	if err != nil || !changed {
		t.Fatalf("Rewrap = changed %v, %v", changed, err)
	}
	if !strings.HasPrefix(re, "v2:"+rotated.CurrentKeyID()+":") {
		t.Errorf("rewrapped value %q does not name the current key", re)
	}
	// Only the data key is re-wrapped: the ciphertext is the same bytes.
	if strings.Split(re, ":")[3] != strings.Split(sealed, ":")[3] {
		t.Error("Rewrap changed the ciphertext")
	}
	if again, changed, err := rotated.Rewrap(re); err != nil || changed || again != re {
		t.Errorf("second Rewrap: changed=%v err=%v", changed, err)
	}
	// The new key alone opens the rewrapped value; the old key alone no longer does.
	onlyNew := mustNew(t, Keys{Current: newK})
	if got, err := onlyNew.Open(re); err != nil || got != "upstream-password" {
		t.Errorf("Open after rewrap without the old key = %q, %v", got, err)
	}
	if _, err := old.Open(re); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("old key opening the rewrapped value: %v", err)
	}
	if got := rotated.Upgrade(sealed); got == sealed || !strings.HasPrefix(got, "v2:"+rotated.CurrentKeyID()+":") {
		t.Errorf("Upgrade = %q", got)
	}
	if got := onlyNew.Upgrade(sealed); got != sealed {
		t.Error("Upgrade of a value it cannot open must return it unchanged")
	}
}

func TestUnknownKeyID(t *testing.T) {
	gone := mustNew(t, Keys{Current: newKey(t)})
	sealed, _ := gone.Seal("x")
	b := mustNew(t, Keys{Current: newKey(t), Previous: []string{newKey(t)}})
	_, err := b.Open(sealed)
	var uk *UnknownKeyError
	if !errors.As(err, &uk) || uk.KeyID != gone.CurrentKeyID() || !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("Open = %v, want an UnknownKeyError naming %s", err, gone.CurrentKeyID())
	}
	for _, want := range []string{gone.CurrentKeyID(), "secrets.previousKeys", "STASHYARD_SECRETS_PREVIOUS_KEYS"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	if _, _, err := b.Rewrap(sealed); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("Rewrap = %v", err)
	}
	if id, err := b.KeyOf(sealed); err != nil || id != gone.CurrentKeyID() {
		t.Errorf("KeyOf names the key even when it is not configured: %q, %v", id, err)
	}
	if b.HasKey(gone.CurrentKeyID()) || !b.HasKey(b.CurrentKeyID()) {
		t.Error("HasKey")
	}
}

func TestLegacyV1Values(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	b1 := mustNew(t, Keys{Current: k1})
	v1 := sealV1(t, b1, "legacy")

	if got, err := b1.Open(v1); err != nil || got != "legacy" {
		t.Fatalf("Open v1 with its key as current = %q, %v", got, err)
	}
	rotated := mustNew(t, Keys{Current: k2, Previous: []string{k1}})
	if got, err := rotated.Open(v1); err != nil || got != "legacy" {
		t.Fatalf("Open v1 with its key as previous = %q, %v", got, err)
	}
	if id, err := rotated.KeyOf(v1); err != nil || id != b1.CurrentKeyID() {
		t.Errorf("KeyOf v1 = %q, %v", id, err)
	}
	// A v1 value on the current key is still rewritten, to record its key's ID.
	re, changed, err := b1.Rewrap(v1)
	if err != nil || !changed || !strings.HasPrefix(re, "v2:"+b1.CurrentKeyID()+":") {
		t.Errorf("Rewrap v1 on the current key = %q, %v, %v", re, changed, err)
	}
	other := mustNew(t, Keys{Current: k2})
	_, err = other.Open(v1)
	var uk *UnknownKeyError
	if !errors.As(err, &uk) || uk.KeyID != "" || !strings.Contains(err.Error(), "secrets.previousKeys") {
		t.Errorf("Open v1 with no matching key = %v", err)
	}
	if _, err := other.KeyOf(v1); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("KeyOf v1 with no matching key = %v", err)
	}
}

func TestTamperedWrappedKeyIsNotUnknownKey(t *testing.T) {
	b := mustNew(t, Keys{Current: newKey(t)})
	s, _ := b.Seal("x")
	parts := strings.Split(s, ":")
	w, _ := base64.RawStdEncoding.DecodeString(parts[2])
	w[len(w)-1] ^= 1
	parts[2] = base64.RawStdEncoding.EncodeToString(w)
	_, err := b.Open(strings.Join(parts, ":"))
	if err == nil || errors.Is(err, ErrUnknownKey) {
		t.Errorf("Open of a tampered wrapped key = %v", err)
	}
	for _, bad := range []string{"v2:XYZ:AA:AA", "v2:0123456:AA:AA", "v2:01234567:!!:AA", "v3:01234567:AA:AA"} {
		if _, err := b.Open(bad); err == nil || errors.Is(err, ErrUnknownKey) {
			t.Errorf("Open(%q) = %v, want a malformed-value error", bad, err)
		}
	}
}

func TestNewKeys(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	if _, err := New(Keys{Previous: []string{k1}}); err == nil {
		t.Error("previous keys without a current key should fail")
	}
	if _, err := New(Keys{Derivation: k1}); err == nil {
		t.Error("a derivation key without a current key should fail")
	}
	if _, err := New(Keys{Current: k1, Previous: []string{"short"}}); err == nil || !strings.Contains(err.Error(), "previous key 1") {
		t.Errorf("bad previous key: %v", err)
	}
	if _, err := New(Keys{Current: k1, Derivation: "short"}); err == nil {
		t.Error("bad derivation key should fail")
	}
	b := mustNew(t, Keys{Current: k1, Previous: []string{k2, k1, k2}})
	if len(b.PreviousKeyIDs()) != 1 {
		t.Errorf("duplicates kept: %v", b.PreviousKeyIDs())
	}
	if mustNew(t, Keys{}).PreviousKeyIDs() != nil {
		t.Error("PreviousKeyIDs of an empty box")
	}
}

func TestDerivationKeySurvivesRotation(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	old := mustNew(t, Keys{Current: k1})
	before := old.DeriveKey("apt-signing:1")
	rotated := mustNew(t, Keys{Current: k2, Previous: []string{k1}})
	if bytes.Equal(rotated.DeriveKey("apt-signing:1"), before) || rotated.DerivationFingerprint() == old.DerivationFingerprint() {
		t.Error("without a derivation key, derived keys follow the current key")
	}
	root, err := DerivationRoot(k1)
	if err != nil || root == k1 {
		t.Fatalf("DerivationRoot = %v", err)
	}
	pinned := mustNew(t, Keys{Current: k2, Derivation: root})
	if !bytes.Equal(pinned.DeriveKey("apt-signing:1"), before) || pinned.LegacyDerivation() ||
		pinned.DerivationFingerprint() != old.DerivationFingerprint() {
		t.Error("the old key's derivation root must derive the same keys as before the rotation")
	}
	if bytes.Equal(pinned.DeriveKey("apt-signing:2"), before) {
		t.Error("purposes must derive different keys")
	}
	// The old master key itself is still accepted: as a configured key, it is recognised...
	legacy := mustNew(t, Keys{Current: k2, Previous: []string{k1}, Derivation: k1})
	if !legacy.LegacyDerivation() || !bytes.Equal(legacy.DeriveKey("apt-signing:1"), before) {
		t.Error("a configured master key as the derivation key must derive as before, flagged legacy")
	}
	// ...and otherwise it is read as a root, with the master-key reading as the alternative.
	unlisted := mustNew(t, Keys{Current: k2, Derivation: k1})
	if unlisted.LegacyDerivation() || unlisted.AltDerivationFingerprint() != old.DerivationFingerprint() {
		t.Error("the alternative reading of the derivation key")
	}
	unlisted.UseAltDerivation()
	if !unlisted.LegacyDerivation() || !bytes.Equal(unlisted.DeriveKey("apt-signing:1"), before) {
		t.Error("UseAltDerivation must read the derivation key as a master key")
	}
	if mustNew(t, Keys{Current: k1}).AltDerivationFingerprint() != "" || mustNew(t, Keys{}).DerivationFingerprint() != "" {
		t.Error("fingerprints without a derivation key or any key")
	}
}

// TestKeyIDCollision: two keys with the same 8-hex ID are refused, not silently merged.
func TestKeyIDCollision(t *testing.T) {
	seen := map[string]string{}
	for range 1 << 22 {
		k := newKey(t)
		id, _ := KeyID(k)
		if other, ok := seen[id]; ok {
			_, err := New(Keys{Current: newKey(t), Previous: []string{other, k}})
			if err == nil || !strings.Contains(err.Error(), id) {
				t.Errorf("colliding previous keys = %v", err)
			}
			return
		}
		seen[id] = k
	}
	t.Skip("no collision found")
}

// TestWrappedKeyBoundToItsID: a value relabelled with another configured key's ID does not open.
func TestWrappedKeyBoundToItsID(t *testing.T) {
	k1, k2 := newKey(t), newKey(t)
	b := mustNew(t, Keys{Current: k1, Previous: []string{k2}})
	s, _ := b.Seal("x")
	id2, _ := KeyID(k2)
	parts := strings.Split(s, ":")
	parts[1] = id2
	if _, err := b.Open(strings.Join(parts, ":")); err == nil {
		t.Error("a relabelled value opened")
	}
	// The AAD is part of the wrapping: unwrapping without it fails.
	p, _ := parse(s)
	if _, err := open(b.current.aead, p.wrapped, nil); err == nil {
		t.Error("the wrapped data key is not bound to its label")
	}
}
