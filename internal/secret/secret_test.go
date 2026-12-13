// SPDX-License-Identifier: Apache-2.0

package secret

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

// newKey returns a random base64-encoded master key.
func newKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestSealOpen(t *testing.T) {
	box, err := NewBox(newKey(t))
	if err != nil {
		t.Fatal(err)
	}
	s1, err := box.Seal("hunter2")
	if err != nil {
		t.Fatal(err)
	}
	s2, _ := box.Seal("hunter2")
	if s1 == s2 {
		t.Error("sealing twice gave identical output; nonces/data keys must be random")
	}
	if strings.Contains(s1, "hunter2") {
		t.Error("plaintext visible in sealed value")
	}
	got, err := box.Open(s1)
	if err != nil || got != "hunter2" {
		t.Errorf("Open = %q, %v", got, err)
	}

	other, _ := NewBox(newKey(t))
	if _, err := other.Open(s1); err == nil {
		t.Error("Open with the wrong master key should fail")
	}
	// Change the last two characters (to ones they are not: "AA" alone is no change when s1 ends in it).
	tail := "AA"
	if strings.HasSuffix(s1, tail) {
		tail = "BB"
	}
	tampered := s1[:len(s1)-2] + tail
	if _, err := box.Open(tampered); err == nil {
		t.Error("Open of tampered value should fail")
	}
	for _, bad := range []string{"", "v1:x", "v2:a:b", "v1:!!:!!", "v1:AA:AA"} {
		if _, err := box.Open(bad); err == nil {
			t.Errorf("Open(%q) should fail", bad)
		}
	}
}

func TestNoKey(t *testing.T) {
	box, err := NewBox("")
	if err != nil {
		t.Fatal(err)
	}
	if box.Enabled() {
		t.Error("empty key box reports enabled")
	}
	if _, err := box.Seal("x"); !errors.Is(err, ErrNoKey) {
		t.Errorf("Seal without key = %v", err)
	}
	if _, err := box.Open("v1:a:b"); !errors.Is(err, ErrNoKey) {
		t.Errorf("Open without key = %v", err)
	}
}

func TestBadKeys(t *testing.T) {
	for _, k := range []string{"not base64!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := NewBox(k); err == nil {
			t.Errorf("NewBox(%q) should fail", k)
		}
	}
}
