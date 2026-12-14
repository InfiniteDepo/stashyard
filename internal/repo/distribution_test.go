// SPDX-License-Identifier: Apache-2.0

package repo_test

import (
	"context"
	"errors"
	"testing"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestParseDistribution(t *testing.T) {
	ok := map[[2]string][2]string{ // format, setting -> namespace, qualifier
		{"apt", "debian:12"}:       {"debian", "debian-12"},
		{"apt", "debian:bookworm"}: {"debian", "debian-bookworm"},
		{"apt", "ubuntu:22.04"}:    {"ubuntu", "ubuntu-22.04"},
		{"apk", "alpine:v3.18"}:    {"alpine", "alpine-3.18"},
		{"apk", "alpine:3.20"}:     {"alpine", "alpine-3.20"},
		{"rpm", "rocky:9"}:         {"rocky-linux", "rocky-linux-9"},
		{"rpm", "almalinux:8"}:     {"almalinux", "almalinux-8"},
		// The Trivy DB's (vulnerabilities.trivyDB).
		{"rpm", "rhel:9"}:             {"redhat", "redhat-9"},
		{"rpm", "amzn:2023"}:          {"amzn", "amzn-2023"},
		{"rpm", "amzn:2"}:             {"amzn", "amzn-2"},
		{"rpm", "sles:15.6"}:          {"suse", "suse-15.6"},
		{"rpm", "sles:15"}:            {"suse", "suse-15"},
		{"rpm", "opensuse-leap:15.6"}: {"opensuse", "opensuse-15.6"},
	}
	for in, want := range ok {
		d, err := repo.ParseDistribution(in[0], in[1])
		if err != nil || d.Namespace() != want[0] || d.Qualifier() != want[1] {
			t.Errorf("ParseDistribution(%q, %q) = %+v (%s, %s), %v", in[0], in[1], d, d.Namespace(), d.Qualifier(), err)
		}
	}
	for _, bad := range [][2]string{{"apt", "debian"}, {"apt", "debian:"}, {"apt", "ubuntu:jammy"}, {"apt", "alpine:v3.18"},
		{"apk", "alpine:edge"}, {"apk", "debian:12"}, {"rpm", "rocky:9.3"}, {"rpm", "rhel:9.2"}, {"rpm", "fedora:40"},
		{"rpm", "amzn:2022.1"}, {"rpm", "sles:15-SP6"}, {"rpm", "opensuse-leap:15"},
		{"generic", "debian:12"}, {"npm", "alpine:v3.18"}, {"apt", "Debian:12"}} {
		if _, err := repo.ParseDistribution(bad[0], bad[1]); !errors.Is(err, repo.ErrInvalid) {
			t.Errorf("ParseDistribution(%q, %q) = %v, want ErrInvalid", bad[0], bad[1], err)
		}
	}
}

// TestDistributionIsStored checks the setting is validated on create and update, and kept for local and remote
// repositories.
func TestDistributionIsStored(t *testing.T) {
	ctx := context.Background()
	s := repo.NewStore(dbtest.New(t), box(t), nil, func(f string) bool { return f == "apt" || f == "rpm" || f == "generic" })
	if _, err := s.Create(ctx, &repo.Repository{Name: "deb-local", Format: "apt", Kind: repo.Local,
		Local: &repo.LocalConfig{Distribution: "debian:12"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, &repo.Repository{Name: "rocky", Format: "rpm", Kind: repo.Remote,
		Remote: &repo.RemoteConfig{URL: "https://mirror.example.org/rocky", Distribution: "rocky:9"}}); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"deb-local": "debian-12", "rocky": "rocky-linux-9"} {
		r, err := s.Get(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if d, ok := r.Distribution(); !ok || d.Qualifier() != want {
			t.Errorf("%s: distribution = %+v %v", name, d, ok)
		}
		if d, ok := r.Clone().Distribution(); !ok || d.Qualifier() != want {
			t.Errorf("%s: clone's distribution = %+v %v", name, d, ok)
		}
	}
	for name, r := range map[string]*repo.Repository{
		"wrong family": {Name: "x", Format: "apt", Kind: repo.Local, Local: &repo.LocalConfig{Distribution: "rocky:9"}},
		"not a distro": {Name: "x", Format: "generic", Kind: repo.Local, Local: &repo.LocalConfig{Distribution: "debian:12"}},
		"remote":       {Name: "x", Format: "rpm", Kind: repo.Remote, Remote: &repo.RemoteConfig{URL: "https://mirror.example.org", Distribution: "rocky"}},
	} {
		if _, err := s.Create(ctx, r); !errors.Is(err, repo.ErrInvalid) {
			t.Errorf("%s: Create = %v, want ErrInvalid", name, err)
		}
	}
	if _, err := s.Update(ctx, "deb-local", &repo.Repository{Local: &repo.LocalConfig{Distribution: "ubuntu:jammy"}}); !errors.Is(err, repo.ErrInvalid) {
		t.Errorf("update to an invalid distribution: %v", err)
	}
	r, err := s.Update(ctx, "deb-local", &repo.Repository{Local: &repo.LocalConfig{Distribution: "ubuntu:24.04"}})
	if err != nil {
		t.Fatal(err)
	}
	if d, _ := r.Distribution(); d.Qualifier() != "ubuntu-24.04" {
		t.Errorf("updated distribution = %+v", d)
	}
}
