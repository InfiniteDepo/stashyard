// SPDX-License-Identifier: Apache-2.0

package format

import (
	"context"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/repo"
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

// lookups answers Recordable's repository lookup with rp, counting the lookups.
func lookups(rp *repo.Repository, n *int) func(context.Context, int64) (*repo.Repository, error) {
	return func(context.Context, int64) (*repo.Repository, error) { *n++; return rp, nil }
}

func TestRecordableRemembersAReplica(t *testing.T) {
	n := 0
	replica := &repo.Repository{Kind: repo.Local, Local: &repo.LocalConfig{Replica: &repo.Replica{Peer: "hq"}}}
	s := &Services{repository: lookups(replica, &n)}
	a := &artifact.Artifact{RepositoryID: 7, Path: "pool/a_1.0_all.deb", Digest: "sha256:aa"}
	ctx := context.Background()
	for range 2 {
		if s.Recordable(ctx, a) {
			t.Fatal("a replica's artifact is recordable")
		}
	}
	if n != 1 {
		t.Fatalf("looked the repository up %d times, want 1", n)
	}
	if _, ok := s.KnownPURL(ctx, a, "debian-12"); ok {
		t.Fatal("a package URL known before one was derived")
	}
	purl := "pkg:deb/debian/a@1.0?arch=all&distro=debian-12"
	if got := s.SetPURL(ctx, a, purl); got.PURL != purl || a.PURL != "" {
		t.Fatalf("SetPURL = %q, original %q", got.PURL, a.PURL)
	}
	got, ok := s.KnownPURL(ctx, a, "debian-12")
	if !ok || got.PURL != purl || got == a {
		t.Fatalf("KnownPURL = %v, %v", got, ok)
	}
	if _, ok := s.KnownPURL(ctx, a, "debian-13"); ok {
		t.Fatal("a package URL for another distribution reused")
	}
	other := *a
	other.Digest = "sha256:bb"
	if _, ok := s.KnownPURL(ctx, &other, "debian-12"); ok {
		t.Fatal("a package URL reused for other content")
	}

	// Promoted: the change notification makes it recordable at once, and what was derived is recorded again.
	replica.Local.Replica = nil
	s.ForgetRepositories()
	if !s.Recordable(ctx, a) || n != 2 {
		t.Fatalf("a promoted replica: recordable %v after %d lookups", s.Recordable(ctx, a), n)
	}
	if _, ok := s.KnownPURL(ctx, a, "debian-12"); ok {
		t.Fatal("a package URL remembered for a repository that records them")
	}
}

func TestRecordable(t *testing.T) {
	n := 0
	ctx := context.Background()
	a := &artifact.Artifact{RepositoryID: 1}
	home := &repo.Repository{Kind: repo.Local, Local: &repo.LocalConfig{}}
	if !(&Services{repository: lookups(home, &n)}).Recordable(ctx, a) {
		t.Fatal("a home's artifact is not recordable")
	}
	now := time.Now()
	fenced := &repo.Repository{Kind: repo.Local, Local: &repo.LocalConfig{}, ReplicationFencedAt: &now}
	if (&Services{repository: lookups(fenced, &n)}).Recordable(ctx, a) {
		t.Fatal("a fenced home's artifact is recordable: it accepts no change")
	}
}
