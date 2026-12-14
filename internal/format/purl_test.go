// SPDX-License-Identifier: Apache-2.0

package format

import (
	"context"
	"testing"

	"github.com/infinitedepo/stashyard/internal/artifact"
)

func TestPURLStale(t *testing.T) {
	for _, tc := range []struct {
		purl, distro string
		stale        bool
	}{
		{"pkg:deb/debian/a@1.0?arch=all&distro=debian-12", "debian-12", false},
		{"pkg:deb/debian/a@1.0?arch=all", "", false},
		{"pkg:deb/debian/a@1.0?arch=all", "debian-12", true},                  // stored before the distribution was set
		{"pkg:deb/debian/a@1.0?arch=all&distro=debian-11", "debian-12", true}, // changed
		{"pkg:deb/debian/a@1.0?arch=all&distro=debian-12", "", true},          // removed
		{"pkg:deb/debian/a?arch=all", "", true},                               // no version
		{"", "", true},
	} {
		if got := PURLStale(tc.purl, tc.distro); got != tc.stale {
			t.Errorf("PURLStale(%q, %q) = %v", tc.purl, tc.distro, got)
		}
	}
}

func TestRecordableRemembersAReplica(t *testing.T) {
	lookups := 0
	s := &Services{isReplica: func(context.Context, int64) (bool, error) { lookups++; return true, nil }}
	a := &artifact.Artifact{RepositoryID: 7, Path: "pool/a_1.0_all.deb", Digest: "sha256:aa"}
	ctx := context.Background()
	for range 2 {
		if s.Recordable(ctx, a) {
			t.Fatal("a replica's artifact is recordable")
		}
	}
	if lookups != 1 {
		t.Fatalf("looked the repository up %d times, want 1", lookups)
	}
	if _, ok := s.KnownPURL(a, "debian-12"); ok {
		t.Fatal("a package URL known before one was derived")
	}
	purl := "pkg:deb/debian/a@1.0?arch=all&distro=debian-12"
	if got := s.SetPURL(ctx, a, purl); got.PURL != purl || a.PURL != "" {
		t.Fatalf("SetPURL = %q, original %q", got.PURL, a.PURL)
	}
	got, ok := s.KnownPURL(a, "debian-12")
	if !ok || got.PURL != purl || got == a {
		t.Fatalf("KnownPURL = %v, %v", got, ok)
	}
	if _, ok := s.KnownPURL(a, "debian-13"); ok {
		t.Fatal("a package URL for another distribution reused")
	}
	other := *a
	other.Digest = "sha256:bb"
	if _, ok := s.KnownPURL(&other, "debian-12"); ok {
		t.Fatal("a package URL reused for other content")
	}
}

func TestRecordableHome(t *testing.T) {
	s := &Services{isReplica: func(context.Context, int64) (bool, error) { return false, nil }}
	if !s.Recordable(context.Background(), &artifact.Artifact{RepositoryID: 1}) {
		t.Fatal("a home's artifact is not recordable")
	}
}
