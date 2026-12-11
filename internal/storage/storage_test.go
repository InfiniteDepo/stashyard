// SPDX-License-Identifier: Apache-2.0

package storage

import "testing"

func TestValidateKey(t *testing.T) {
	good := []string{"a", "blobs/sha256/ab/abcdef", "uploads/0f-6e_x.tmp", "A/B.c"}
	for _, k := range good {
		if err := ValidateKey(k); err != nil {
			t.Errorf("ValidateKey(%q) = %v, want nil", k, err)
		}
	}
	bad := []string{"", "/a", "a/", "a//b", "../a", "a/../b", "a/./b", "a b", "a\\b", "ä", string(make([]byte, 1025))}
	for _, k := range bad {
		if err := ValidateKey(k); err == nil {
			t.Errorf("ValidateKey(%q) = nil, want error", k)
		}
	}
}

func TestValidatePrefix(t *testing.T) {
	for _, p := range []string{"", "blobs/", "blobs/sha256"} {
		if err := ValidatePrefix(p); err != nil {
			t.Errorf("ValidatePrefix(%q) = %v", p, err)
		}
	}
	if err := ValidatePrefix("../"); err == nil {
		t.Error("ValidatePrefix(../) should fail")
	}
}

func TestBlobKey(t *testing.T) {
	if got := BlobKey("abcdef"); got != "blobs/sha256/ab/abcdef" {
		t.Errorf("BlobKey = %q", got)
	}
}
