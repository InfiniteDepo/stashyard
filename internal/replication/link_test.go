// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/httpx"
)

func TestParseLinkKey(t *testing.T) {
	k := newLinkKey()
	if b, err := base64.StdEncoding.DecodeString(k); err != nil || len(b) != linkKeySize {
		t.Fatalf("newLinkKey = %q (%v)", k, err)
	}
	if k == newLinkKey() {
		t.Error("two link keys are the same")
	}
	for _, in := range []string{k, " " + k + "\n", strings.TrimRight(k, "=")} {
		if got, err := parseLinkKey(in); err != nil || got != k {
			t.Errorf("parseLinkKey(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "syr_abc", base64.StdEncoding.EncodeToString(make([]byte, 16)),
		base64.StdEncoding.EncodeToString(make([]byte, 33)), "!" + k[1:]} {
		if _, err := parseLinkKey(in); !errors.Is(err, httpx.ErrBadRequest) {
			t.Errorf("parseLinkKey(%q) = %v, want invalid", in, err)
		} else if strings.Contains(err.Error(), in) && in != "" {
			t.Errorf("the error repeats the key: %v", err)
		}
	}
}

// TestLinkSealing: a value sealed for one repository, kind, path, feed, epoch and home identity opens only there, and
// only with the same link key: it cannot be replayed into another repository, slot or feed, nor served with another
// identity.
func TestLinkSealing(t *testing.T) {
	link, other := newLinkKey(), newLinkKey()
	const uid, feed = "4b0f6f4e-0000-4000-8000-000000000001", "7d9c2a11-0000-4000-8000-000000000002"
	key, err := sealKey(link, feed)
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("the signing seed")
	home := homeIdentity{ID: 7, Name: "debs", Format: "apt", CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 6000, time.UTC)}
	with := func(change func(*homeIdentity)) homeIdentity {
		h := home
		change(&h)
		return h
	}
	// The creation time binds as an instant, as JSON carries it: in any time zone it is the same binding.
	if string(sealAAD(uid, MaterialSeed, "", 1, home)) != string(sealAAD(uid, MaterialSeed, "", 1,
		with(func(h *homeIdentity) { h.CreatedAt = h.CreatedAt.In(time.FixedZone("x", 3600)) }))) {
		t.Error("the binding depends on the creation time's zone")
	}
	sealed, err := sealLink(key, sealAAD(uid, MaterialSeed, "", 1, home), secret)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sealed, base64.StdEncoding.EncodeToString(secret)) {
		t.Fatal("the plaintext shows in the sealed value")
	}
	again, _ := sealLink(key, sealAAD(uid, MaterialSeed, "", 1, home), secret)
	if again == sealed {
		t.Error("sealing twice gives the same value: the nonce is not random")
	}
	if got, err := openLink(key, sealAAD(uid, MaterialSeed, "", 1, home), sealed); err != nil || string(got) != string(secret) {
		t.Fatalf("open = %q, %v", got, err)
	}
	otherFeed, _ := sealKey(link, "7d9c2a11-0000-4000-8000-000000000003")
	wrongLink, _ := sealKey(other, feed)
	for name, c := range map[string]struct {
		key []byte
		aad []byte
	}{
		"another repository": {key, sealAAD("4b0f6f4e-0000-4000-8000-000000000009", MaterialSeed, "", 1, home)},
		"another kind":       {key, sealAAD(uid, MaterialFile, "", 1, home)},
		"another path":       {key, sealAAD(uid, MaterialSeed, "_apk/key", 1, home)},
		"another epoch":      {key, sealAAD(uid, MaterialSeed, "", 2, home)},
		"another home id":    {key, sealAAD(uid, MaterialSeed, "", 1, with(func(h *homeIdentity) { h.ID++ }))},
		"another name":       {key, sealAAD(uid, MaterialSeed, "", 1, with(func(h *homeIdentity) { h.Name = "other" }))},
		"another format":     {key, sealAAD(uid, MaterialSeed, "", 1, with(func(h *homeIdentity) { h.Format = "rpm" }))},
		"another creation time": {key, sealAAD(uid, MaterialSeed, "", 1, with(func(h *homeIdentity) {
			h.CreatedAt = h.CreatedAt.Add(time.Microsecond)
		}))},
		"another feed":     {otherFeed, sealAAD(uid, MaterialSeed, "", 1, home)},
		"another link key": {wrongLink, sealAAD(uid, MaterialSeed, "", 1, home)},
	} {
		if _, err := openLink(c.key, c.aad, sealed); !errors.Is(err, errLinkOpen) {
			t.Errorf("%s: open = %v, want errLinkOpen", name, err)
		}
	}
	// Fields are length-prefixed: moving a separator between them gives another binding.
	if string(sealAAD("a", "b\x00c", "", 1, home)) == string(sealAAD("a\x00b", "c", "", 1, home)) {
		t.Error("the binding is ambiguous")
	}
	tampered := []byte(sealed)
	tampered[len(tampered)-3] ^= 1
	if _, err := openLink(key, sealAAD(uid, MaterialSeed, "", 1, home), string(tampered)); !errors.Is(err, errLinkOpen) {
		t.Errorf("tampered: %v", err)
	}
	if _, err := openLink(key, nil, "not base64!"); !errors.Is(err, errLinkOpen) {
		t.Errorf("garbage: %v", err)
	}
}
