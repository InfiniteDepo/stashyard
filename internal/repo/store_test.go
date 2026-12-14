// SPDX-License-Identifier: Apache-2.0

package repo_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/notify"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/secret"
)

func box(t *testing.T) *secret.Box {
	t.Helper()
	b, err := secret.NewBox(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func known(f string) bool { return f == "generic" || f == "other" }

func ptr[T any](v T) *T { return &v }

func TestCRUD(t *testing.T) {
	ctx := context.Background()
	s := repo.NewStore(dbtest.New(t), box(t), nil, known)

	local, err := s.Create(ctx, &repo.Repository{Name: "files-local", Format: "generic", Kind: repo.Local})
	if err != nil {
		t.Fatal(err)
	}
	if local.Local == nil || local.CreatedAt.IsZero() {
		t.Errorf("created local = %+v", local)
	}

	remote, err := s.Create(ctx, &repo.Repository{Name: "files-remote", Format: "generic", Kind: repo.Remote,
		Remote: &repo.RemoteConfig{URL: "https://files.example.org/dl", Username: "reader", Password: ptr("s3cret"),
			MetadataTTL: repo.Duration(time.Minute), Include: []string{"**/*.tgz"}}})
	if err != nil {
		t.Fatal(err)
	}
	if !remote.Remote.PasswordSet || remote.Remote.Password != nil {
		t.Errorf("remote password state = set %v, value %v", remote.Remote.PasswordSet, remote.Remote.Password)
	}
	pw, err := s.Box().Open(remote.Remote.SealedPassword())
	if err != nil || pw != "s3cret" {
		t.Errorf("stored password opens to %q, %v", pw, err)
	}
	out, _ := json.Marshal(remote)
	if strings.Contains(string(out), "s3cret") || strings.Contains(string(out), "sealed") {
		t.Errorf("JSON leaks the password: %s", out)
	}

	virt, err := s.Create(ctx, &repo.Repository{Name: "files", Format: "generic", Kind: repo.Virtual,
		Virtual: &repo.VirtualConfig{Members: []string{"files-local", "files-remote"}, DefaultDeploy: "files-local"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(virt.Virtual.Members, ",") != "files-local,files-remote" {
		t.Errorf("members = %v", virt.Virtual.Members)
	}

	all, err := s.List(ctx)
	if err != nil || len(all) != 3 || all[0].Name != "files" {
		t.Errorf("List = %d repos, %v", len(all), err)
	}

	// Update keeps the password when omitted, clears it on "".
	upd, err := s.Update(ctx, "files-remote", &repo.Repository{Description: "proxy",
		Remote: &repo.RemoteConfig{URL: "https://files.example.org/v2", Offline: true}})
	if err != nil {
		t.Fatal(err)
	}
	if !upd.Remote.PasswordSet || upd.Remote.URL != "https://files.example.org/v2" || upd.Description != "proxy" {
		t.Errorf("after update: %+v", upd.Remote)
	}
	upd, err = s.Update(ctx, "files-remote", &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://files.example.org/v2", Password: ptr("")}})
	if err != nil || upd.Remote.PasswordSet {
		t.Errorf("clearing password: set=%v err=%v", upd.Remote.PasswordSet, err)
	}

	// Members cannot be deleted while used; the virtual repository can.
	if err := s.Delete(ctx, "files-local"); !errors.Is(err, repo.ErrInUse) {
		t.Errorf("delete member: %v, want ErrInUse", err)
	}
	if err := s.Delete(ctx, "files"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "files-local"); err != nil {
		t.Errorf("delete former member: %v", err)
	}
	if err := s.Delete(ctx, "files-local"); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
	if _, err := s.Get(ctx, "files-local"); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("Get deleted: %v", err)
	}
}

func TestValidation(t *testing.T) {
	ctx := context.Background()
	s := repo.NewStore(dbtest.New(t), box(t), nil, known)
	if _, err := s.Create(ctx, &repo.Repository{Name: "loc", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, &repo.Repository{Name: "rem", Format: "generic", Kind: repo.Remote,
		Remote: &repo.RemoteConfig{URL: "https://files.example.org"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, &repo.Repository{Name: "oth", Format: "other", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}

	cases := map[string]*repo.Repository{
		"bad name":         {Name: "Bad Name", Format: "generic", Kind: repo.Local},
		"reserved name":    {Name: "new", Format: "generic", Kind: repo.Local},
		"unknown format":   {Name: "x", Format: "nope", Kind: repo.Local},
		"bad kind":         {Name: "x", Format: "generic", Kind: "cloud"},
		"two blocks":       {Name: "x", Format: "generic", Kind: repo.Local, Local: &repo.LocalConfig{}, Remote: &repo.RemoteConfig{}},
		"remote no block":  {Name: "x", Format: "generic", Kind: repo.Remote},
		"remote bad url":   {Name: "x", Format: "generic", Kind: repo.Remote, Remote: &repo.RemoteConfig{URL: "ftp://x"}},
		"remote url creds": {Name: "x", Format: "generic", Kind: repo.Remote, Remote: &repo.RemoteConfig{URL: "https://u:p@files.example.org"}},
		"negative size":    {Name: "x", Format: "generic", Kind: repo.Local, Local: &repo.LocalConfig{MaxUploadSize: -1}},
		"virtual no block": {Name: "x", Format: "generic", Kind: repo.Virtual},
		"virtual self":     {Name: "x", Format: "generic", Kind: repo.Virtual, Virtual: &repo.VirtualConfig{Members: []string{"x"}}},
		"virtual dup":      {Name: "x", Format: "generic", Kind: repo.Virtual, Virtual: &repo.VirtualConfig{Members: []string{"loc", "loc"}}},
		"virtual missing":  {Name: "x", Format: "generic", Kind: repo.Virtual, Virtual: &repo.VirtualConfig{Members: []string{"ghost"}}},
		"virtual format":   {Name: "x", Format: "generic", Kind: repo.Virtual, Virtual: &repo.VirtualConfig{Members: []string{"oth"}}},
		"deploy not member": {Name: "x", Format: "generic", Kind: repo.Virtual,
			Virtual: &repo.VirtualConfig{Members: []string{"loc"}, DefaultDeploy: "rem"}},
		"deploy not local": {Name: "x", Format: "generic", Kind: repo.Virtual,
			Virtual: &repo.VirtualConfig{Members: []string{"rem"}, DefaultDeploy: "rem"}},
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := s.Create(ctx, r); !errors.Is(err, repo.ErrInvalid) {
				t.Errorf("Create = %v, want ErrInvalid", err)
			}
		})
	}

	if _, err := s.Create(ctx, &repo.Repository{Name: "loc", Format: "generic", Kind: repo.Local}); !errors.Is(err, repo.ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	if _, err := s.Update(ctx, "loc", &repo.Repository{Kind: repo.Remote}); !errors.Is(err, repo.ErrInvalid) {
		t.Errorf("changing kind: %v", err)
	}
	if _, err := s.Update(ctx, "ghost", &repo.Repository{}); !errors.Is(err, repo.ErrNotFound) {
		t.Errorf("update missing: %v", err)
	}

	noKey := repo.NewStore(dbtest.New(t), &secret.Box{}, nil, known)
	if _, err := noKey.Create(ctx, &repo.Repository{Name: "x", Format: "generic", Kind: repo.Remote,
		Remote: &repo.RemoteConfig{URL: "https://files.example.org", Password: ptr("pw")}}); !errors.Is(err, repo.ErrInvalid) {
		t.Errorf("password without key: %v, want refusal", err)
	}
}

// TestCacheInvalidationAcrossNodes uses two stores on one database, as two nodes would.
func TestCacheInvalidationAcrossNodes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := dbtest.New(t)
	log := slog.New(slog.DiscardHandler)
	busA, busB := notify.NewBus(pool, log), notify.NewBus(pool, log)
	a := repo.NewStore(pool, box(t), busA, known)
	b := repo.NewStore(pool, box(t), busB, known)
	go busA.Run(ctx)
	go busB.Run(ctx)
	<-busA.Ready()
	<-busB.Ready()

	if _, err := a.Create(ctx, &repo.Repository{Name: "shared", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	got, err := b.Get(ctx, "shared") // cached on node B now
	if err != nil || got.Local.AllowOverwrite {
		t.Fatal(got, err)
	}
	if _, err := a.Update(ctx, "shared", &repo.Repository{Local: &repo.LocalConfig{AllowOverwrite: true}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := b.Get(ctx, "shared")
		if err == nil && got.Local.AllowOverwrite {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("node B still serves the stale repository config")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A name that names no repository is remembered as missing, as a repository is remembered: asking again costs no
// database round trip (so a missing name answers as fast as an existing one), until a repository of that name is
// created on this node or any other.
func TestMissesCached(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := dbtest.New(t)
	log := slog.New(slog.DiscardHandler)
	busA, busB := notify.NewBus(pool, log), notify.NewBus(pool, log)
	a := repo.NewStore(pool, box(t), busA, known)
	b := repo.NewStore(pool, box(t), busB, known)
	go busA.Run(ctx)
	go busB.Run(ctx)
	<-busA.Ready()
	<-busB.Ready()

	for _, s := range []*repo.Store{a, b} {
		for range 3 {
			if _, err := s.Get(ctx, "later"); !errors.Is(err, repo.ErrNotFound) {
				t.Fatalf("Get of a missing repository: %v", err)
			}
		}
		if n := s.Loads(); n != 1 {
			t.Fatalf("three Gets of a missing name read the database %d times, want once", n)
		}
	}
	// Created on node A: node A sees it at once, node B once the change is announced (never after the cache's
	// lifetime: the miss is dropped like a cached definition).
	if _, err := a.Create(ctx, &repo.Repository{Name: "later", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Get(ctx, "later"); err != nil {
		t.Fatalf("node A, right after creating it: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := b.Get(ctx, "later")
		if err == nil {
			break
		}
		if !errors.Is(err, repo.ErrNotFound) || time.Now().After(deadline) {
			t.Fatalf("node B still answers %v for a repository created on node A", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A miss read just before a change was announced is not remembered after it: the repository may have been created
// since the read.
func TestMissReadBeforeChangeNotCached(t *testing.T) {
	ctx := context.Background()
	s := repo.NewStore(dbtest.New(t), box(t), nil, known)
	s.SetLoaded(s.Forget) // as if a change were announced while each read was under way
	for range 2 {
		if _, err := s.Get(ctx, "racing"); !errors.Is(err, repo.ErrNotFound) {
			t.Fatal(err)
		}
	}
	if n := s.Loads(); n != 2 {
		t.Fatalf("reads = %d, want 2: a miss read across a change must not be cached", n)
	}
	s.SetLoaded(nil)
	if _, err := s.Create(ctx, &repo.Repository{Name: "cached", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	before := s.Loads()
	s.SetLoaded(s.Forget)
	s.Forget()
	for range 2 {
		if _, err := s.Get(ctx, "cached"); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.Loads() - before; n != 2 {
		t.Fatalf("reads = %d, want 2: a definition read across a change must not be cached", n)
	}
}

func TestDurationJSON(t *testing.T) {
	var d repo.Duration
	if err := json.Unmarshal([]byte(`"90s"`), &d); err != nil || d.Std() != 90*time.Second {
		t.Errorf("unmarshal = %v, %v", d, err)
	}
	if err := json.Unmarshal([]byte(`90`), &d); err == nil {
		t.Error("number should be rejected")
	}
	if err := json.Unmarshal([]byte(`"soon"`), &d); err == nil {
		t.Error("bad duration should be rejected")
	}
	b, _ := json.Marshal(repo.Duration(time.Hour))
	if string(b) != `"1h0m0s"` {
		t.Errorf("marshal = %s", b)
	}
}

// An empty severities list means "count none" and must survive JSON and copies; null inherits the global list.
func TestVulnSeveritiesEmptyIsKept(t *testing.T) {
	var p repo.VulnPolicy
	if err := json.Unmarshal([]byte(`{"severities":[]}`), &p); err != nil {
		t.Fatal(err)
	}
	if c := p.Clone(); c.Severities == nil {
		t.Error("Clone dropped the empty list")
	}
	if b, _ := json.Marshal(p); !strings.Contains(string(b), `"severities":[]`) {
		t.Errorf("marshal = %s", b)
	}
}

func TestPeriodAndByteSize(t *testing.T) {
	var r repo.CleanupRule
	if err := json.Unmarshal([]byte(`{"action":"cleanup","olderThan":"30d","notDownloadedFor":"36h","maxSize":"10GiB"}`), &r); err != nil {
		t.Fatal(err)
	}
	if r.OlderThan.Std() != 30*24*time.Hour || r.NotDownloadedFor.Std() != 36*time.Hour || r.MaxSize != 10<<30 {
		t.Errorf("rule = %+v", r)
	}
	b, _ := json.Marshal(r)
	if !strings.Contains(string(b), `"olderThan":"30d"`) || !strings.Contains(string(b), `"maxSize":"10GiB"`) ||
		!strings.Contains(string(b), `"notDownloadedFor":"36h0m0s"`) {
		t.Errorf("marshal = %s", b)
	}
	for in, want := range map[string]repo.ByteSize{`500`: 500, `"500MB"`: 500e6, `"1.5KiB"`: 1536, `"2 TB"`: 2e12} {
		var s repo.ByteSize
		if err := json.Unmarshal([]byte(in), &s); err != nil || s != want {
			t.Errorf("ByteSize(%s) = %d, %v", in, s, err)
		}
	}
	for _, bad := range []string{`"lots"`, `"-1GB"`, `"5XB"`} {
		var s repo.ByteSize
		if err := json.Unmarshal([]byte(bad), &s); err == nil {
			t.Errorf("ByteSize(%s) accepted", bad)
		}
	}
	for _, bad := range []string{`"30days"`, `"-1d"`, `30`} {
		var p repo.Period
		if err := json.Unmarshal([]byte(bad), &p); err == nil {
			t.Errorf("Period(%s) accepted", bad)
		}
	}
}
