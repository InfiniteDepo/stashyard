// SPDX-License-Identifier: Apache-2.0

package repo_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/httpx"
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
		"overwrite pattern": {Name: "x", Format: "generic", Kind: repo.Local,
			Local: &repo.LocalConfig{OverwriteRules: []repo.OverwriteRule{{Pattern: "a/**"}, {Pattern: "b/"}}}},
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
	// The request field each error is about, for the API's error body (httpx.FieldOf) and the portal; the
	// others are about no single field, or about the database (a member that does not exist).
	fields := map[string]string{
		"bad name":          "name",
		"reserved name":     "name",
		"unknown format":    "format",
		"bad kind":          "kind",
		"remote no block":   "remote.url",
		"remote bad url":    "remote.url",
		"remote url creds":  "remote.url",
		"negative size":     "local.maxUploadSize",
		"overwrite pattern": "local.overwriteRules[1].pattern",
		"virtual no block":  "virtual.members",
		"virtual self":      "virtual.members",
		"virtual dup":       "virtual.members",
		"deploy not member": "virtual.defaultDeploy",
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := s.Create(ctx, r)
			if !errors.Is(err, repo.ErrInvalid) {
				t.Errorf("Create = %v, want ErrInvalid", err)
			}
			if got := httpx.FieldOf(err); got != fields[name] {
				t.Errorf("field of %v = %q, want %q", err, got, fields[name])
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

// Get answers a name outside the node's set of repository names without a database read and keeps nothing for it,
// so probing names costs no memory; a repository created on any node is found once its creation is announced.
func TestNameSet(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := dbtest.New(t)
	log := slog.New(slog.DiscardHandler)
	busA, busB := notify.NewBus(pool, log), notify.NewBus(pool, log)
	a := repo.NewStore(pool, box(t), busA, known)
	b := repo.NewStore(pool, box(t), busB, known)
	// Created before the buses listen, so no announcement arrives later to drop the sets read below.
	if _, err := a.Create(ctx, &repo.Repository{Name: "first", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	go busA.Run(ctx)
	go busB.Run(ctx)
	<-busA.Ready()
	<-busB.Ready()

	probe := []string{"later", "later", "later", strings.Repeat("a", 64), strings.Repeat("x", 1<<20), "UPPER", "a/b", "", "..",
		strings.Repeat("y", 900<<10) + "-cache"}
	for _, s := range []*repo.Store{a, b} {
		if _, err := s.Get(ctx, "first"); err != nil {
			t.Fatal(err)
		}
		loads, nameLoads := s.Loads(), s.NameLoads()
		for _, name := range probe {
			if _, err := s.Get(ctx, name); !errors.Is(err, repo.ErrNotFound) {
				t.Fatalf("Get(%.20q): %v, want ErrNotFound", name, err)
			}
		}
		if s.Loads() != loads || s.NameLoads() != nameLoads || s.NameCount() != 1 {
			t.Fatalf("probing read %d definitions and %d name sets, and %d names are held; want none, none, 1",
				s.Loads()-loads, s.NameLoads()-nameLoads, s.NameCount())
		}
	}
	// A name that is not a valid one is not quoted back.
	if _, err := a.Get(ctx, strings.Repeat("x", 1<<20)); err == nil || len(err.Error()) > 100 {
		t.Errorf("error for a long name is %d bytes", len(err.Error()))
	}
	// Created on node A: node A sees it at once, node B once the creation is announced.
	if _, err := a.Create(ctx, &repo.Repository{Name: "later", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Get(ctx, "later"); err != nil {
		t.Fatalf("node A, right after creating it: %v", err)
	}
	waitFound(t, b, "later")
}

// TestNameSetCreatedOnAnotherNode: a repository created on another node is found at once, before that node's
// notification arrives (here, none ever does): its client was told it exists. A name the set lacks costs one lookup
// of that name, and nothing is kept for a name that does not exist.
func TestNameSetCreatedOnAnotherNode(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	a := repo.NewStore(pool, box(t), nil, known)
	b := repo.NewStore(pool, box(t), nil, known) // no bus: b hears of nothing a does
	if _, err := b.Get(ctx, "nothing-yet"); !errors.Is(err, repo.ErrNotFound) {
		t.Fatal(err)
	}
	if b.NameCount() != 0 {
		t.Fatalf("b holds %d names, want a current, empty set", b.NameCount())
	}
	for i := range 200 {
		name := fmt.Sprintf("made-on-a-%d", i)
		if _, err := a.Create(ctx, &repo.Repository{Name: name, Format: "generic", Kind: repo.Local}); err != nil {
			t.Fatal(err)
		}
		if r, err := b.Get(ctx, name); err != nil || r.Name != name {
			t.Fatalf("node B right after node A created %s: %v", name, err)
		}
	}
	// Each lookup of a name outside the set took one lookup of it; a missing name keeps nothing, an existing one its
	// definition (read again only after a change).
	probes, loads, nameLoads := b.Probes(), b.Loads(), b.NameLoads()
	for range 3 {
		if _, err := b.Get(ctx, "never-made"); !errors.Is(err, repo.ErrNotFound) {
			t.Fatal(err)
		}
		if _, err := b.Get(ctx, "made-on-a-7"); err != nil {
			t.Fatal(err)
		}
	}
	if b.Probes()-probes != 6 || b.Loads() != loads || b.NameLoads() != nameLoads || b.NameCount() != 0 {
		t.Errorf("lookups: %d of names, %d definitions, %d name sets, %d names held; want 6, 0, 0, 0",
			b.Probes()-probes, b.Loads()-loads, b.NameLoads()-nameLoads, b.NameCount())
	}
	// While reading the set fails (and Get backs off from it), every name is read on its own: found all the same.
	defer repo.SetNamesBackoff(time.Hour)()
	b.SetNamesErr(func() error { return errors.New("connection refused") })
	b.Forget()
	if _, err := a.Create(ctx, &repo.Repository{Name: "during-backoff", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := b.Get(ctx, "during-backoff"); err != nil {
			t.Fatalf("during the back-off: %v", err)
		}
	}
}

// waitFound waits until s finds the repository name.
func waitFound(t *testing.T, s *repo.Store, name string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := s.Get(context.Background(), name)
		if err == nil {
			return
		}
		if !errors.Is(err, repo.ErrNotFound) || time.Now().After(deadline) {
			t.Fatalf("%s still answers %v", name, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A node whose notification connection dropped (and so may have missed changes) reads its names and definitions
// again. (A repository created meanwhile is found anyway: TestNameSetCreatedOnAnotherNode.)
func TestNameSetReadAgainOnReset(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := dbtest.New(t)
	bus := notify.NewBus(pool, slog.New(slog.DiscardHandler))
	s := repo.NewStore(pool, box(t), bus, known)
	if _, err := s.Create(ctx, &repo.Repository{Name: "missed", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	go bus.Run(ctx)
	<-bus.Ready()
	if _, err := s.Get(ctx, "missed"); err != nil {
		t.Fatal(err)
	}
	// Deleted without a notification, as if this node had missed it.
	if _, err := pool.Exec(ctx, `DELETE FROM repositories WHERE name = 'missed'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "missed"); err != nil {
		t.Fatalf("before the reset: %v, want the definition read before the delete", err)
	}
	if _, err := pool.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity
		WHERE query LIKE 'LISTEN%' AND pid <> pg_backend_pid() AND datname = current_database()`); err != nil {
		t.Fatal(err)
	}
	waitGone(t, s, "missed")
}

// waitGone waits until s answers ErrNotFound for the repository name.
func waitGone(t *testing.T, s *repo.Store, name string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, err := s.Get(context.Background(), name)
		if errors.Is(err, repo.ErrNotFound) {
			return
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("%s still answers %v", name, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A set of names, and the definitions read with it, is read again after a while: a change whose announcement was
// missed shows after that at the latest.
func TestNameSetExpires(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	s := repo.NewStore(pool, box(t), nil, known)
	defer s.SetTTL(200 * time.Millisecond)()
	if _, err := s.Create(ctx, &repo.Repository{Name: "unannounced", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, "unannounced"); err != nil {
		t.Fatal(err)
	}
	nameLoads := s.NameLoads()
	if _, err := pool.Exec(ctx, `DELETE FROM repositories WHERE name = 'unannounced'`); err != nil {
		t.Fatal(err)
	}
	waitGone(t, s, "unannounced")
	time.Sleep(300 * time.Millisecond)
	if _, err := s.Get(ctx, "other"); !errors.Is(err, repo.ErrNotFound) {
		t.Fatal(err)
	}
	if s.NameLoads() == nameLoads {
		t.Error("the set of names was not read again after its lifetime")
	}
}

// A set of names read just before a creation was announced is not kept: it may lack the new repository.
func TestNameSetReadAcrossChange(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	a := repo.NewStore(pool, box(t), nil, known)
	other := repo.NewStore(pool, box(t), nil, known)
	var once sync.Once
	a.SetNamesLoaded(func() {
		once.Do(func() {
			// Another node creates "raced" after this one read its names; the announcement reaches this node
			// before the set is kept.
			if _, err := other.Create(ctx, &repo.Repository{Name: "raced", Format: "generic", Kind: repo.Local}); err != nil {
				t.Error(err)
			}
			a.Forget()
		})
	})
	if _, err := a.Get(ctx, "raced"); err != nil {
		t.Fatalf("a repository created while the names were read: %v", err)
	}
	if _, err := a.Get(ctx, "raced"); err != nil {
		t.Fatalf("and again: %v", err)
	}

	// Deleted by another node while the names (and definitions) were read: what was read is not kept, so the
	// repository is not found afterwards.
	b := repo.NewStore(pool, box(t), nil, known)
	if _, err := b.Get(ctx, "raced"); err != nil {
		t.Fatal(err)
	}
	b.Forget()
	var deleted sync.Once
	b.SetNamesLoaded(func() {
		deleted.Do(func() {
			if err := other.Delete(ctx, "raced"); err != nil {
				t.Error(err)
			}
			b.Forget()
		})
	})
	for range 2 {
		if _, err := b.Get(ctx, "raced"); !errors.Is(err, repo.ErrNotFound) {
			t.Fatalf("a repository deleted while the names were read: %v, want ErrNotFound", err)
		}
	}
}

// Without a set of names (reading it failed), Get reads the database: it never answers "not found" for a
// repository that exists.
func TestNameSetReadFails(t *testing.T) {
	defer repo.SetNamesBackoff(0)() // TestNameSetBackoff covers waiting before trying again
	ctx := context.Background()
	s := repo.NewStore(dbtest.New(t), box(t), nil, known)
	if _, err := s.Create(ctx, &repo.Repository{Name: "exists", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	s.SetNamesErr(func() error { return errors.New("connection refused") })
	s.Forget()
	if _, err := s.Get(ctx, "exists"); err != nil {
		t.Fatalf("Get without a set of names: %v", err)
	}
	if _, err := s.Get(ctx, "missing"); !errors.Is(err, repo.ErrNotFound) {
		t.Fatalf("Get of a missing repository without a set of names: %v", err)
	}
	if s.NameCount() != -1 {
		t.Fatalf("a set of %d names is held, want none", s.NameCount())
	}
	s.SetNamesErr(nil)
	if _, err := s.Get(ctx, "missing"); !errors.Is(err, repo.ErrNotFound) || s.NameCount() != 1 {
		t.Fatalf("once the names can be read: %v, %d names", err, s.NameCount())
	}
}

// A definition read just before a change was announced is not cached after it.
func TestDefinitionReadAcrossChangeNotCached(t *testing.T) {
	ctx := context.Background()
	s := repo.NewStore(dbtest.New(t), box(t), nil, known)
	if _, err := s.Create(ctx, &repo.Repository{Name: "cached", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	// Without a set of names, so Get reads the definition on its own (a set read with the names is guarded the same
	// way: TestNameSetReadAcrossChange).
	s.SetNamesErr(func() error { return errors.New("connection refused") })
	s.Forget()
	before := s.Loads()
	s.SetLoaded(s.Forget)
	for range 2 {
		if _, err := s.Get(ctx, "cached"); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.Loads() - before; n != 2 {
		t.Fatalf("reads = %d, want 2: a definition read across a change must not be cached", n)
	}
}

// The definitions are read with the set of names: once the set is read, an existing repository that was never looked
// up is answered from memory, as a missing one is, so the two take the same time.
func TestNameSetReadsDefinitions(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	s := repo.NewStore(pool, box(t), nil, known)
	for _, r := range []*repo.Repository{
		{Name: "one", Format: "generic", Kind: repo.Local},
		{Name: "two", Format: "generic", Kind: repo.Local},
		{Name: "both", Format: "generic", Kind: repo.Virtual, Virtual: &repo.VirtualConfig{Members: []string{"two", "one"}}},
	} {
		if _, err := s.Create(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	s.Forget()
	if _, err := s.Get(ctx, "missing"); !errors.Is(err, repo.ErrNotFound) {
		t.Fatal(err)
	}
	before := s.Loads()
	for _, name := range []string{"one", "two", "both"} {
		r, err := s.Get(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		if name == "both" && strings.Join(r.Virtual.Members, ",") != "two,one" {
			t.Errorf("members read with the names: %v", r.Virtual.Members)
		}
	}
	if n := s.Loads() - before; n != 0 {
		t.Errorf("Get read %d definitions on their own after the set of names was read, want none", n)
	}
	// A definition that does not decode is not kept with the names: Get reads it, and reports the error.
	if _, err := pool.Exec(ctx, `INSERT INTO repositories (name, format, kind, description, config)
		VALUES ('broken', 'generic', 'local', '', '{"local": 5}')`); err != nil {
		t.Fatal(err)
	}
	s.Forget()
	before = s.Loads()
	if _, err := s.Get(ctx, "broken"); err == nil || !strings.Contains(err.Error(), "decode config of broken") {
		t.Errorf("Get of a definition that does not decode: %v", err)
	}
	if n := s.Loads() - before; n != 1 {
		t.Errorf("reads of the broken definition = %d, want 1", n)
	}
	if _, err := s.Get(ctx, "one"); err != nil {
		t.Errorf("the others are still read with the names: %v", err)
	}
}

// After a change, the lookups that need the set of names meanwhile share its reads: those that come before a read
// starts its query share that read, and those that come once it started share the next one (TestNameSetReadAfterGet
// says why), so a burst of lookups reads the set at most twice.
func TestNameSetReadOnce(t *testing.T) {
	ctx := context.Background()
	s := repo.NewStore(dbtest.New(t), box(t), nil, known)
	if _, err := s.Create(ctx, &repo.Repository{Name: "exists", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	s.Forget()
	for _, at := range []string{"before the query", "after the query"} {
		t.Run(at, func(t *testing.T) {
			s.Forget()
			release := make(chan struct{})
			var once sync.Once
			hold := func() { once.Do(func() { <-release }) }
			// The first read waits before its query, or after it, until every lookup came.
			s.SetNamesReading(nil)
			s.SetNamesLoaded(nil)
			if at == "before the query" {
				s.SetNamesReading(hold)
			} else {
				s.SetNamesLoaded(hold)
			}
			defer s.SetNamesReading(nil)
			defer s.SetNamesLoaded(nil)
			before := s.NameLoads()
			const n = 100
			var wg sync.WaitGroup
			errs := make(chan error, n)
			for i := range n {
				wg.Go(func() {
					name := "exists"
					if i%2 == 1 {
						name = "missing"
					}
					_, err := s.Get(ctx, name)
					if (name == "exists") != (err == nil) {
						errs <- err
					}
				})
			}
			// Let every Get reach the set before the read in progress ends.
			time.Sleep(200 * time.Millisecond)
			close(release)
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Errorf("Get: %v", err)
			}
			// Before the query, the first Get starts the read and marks it started at once (its hook runs then):
			// the others come once it started, and share the next read, as after the query.
			if got := s.NameLoads() - before; got != 2 {
				t.Errorf("%d concurrent lookups read the set of names %d times, want 2", n, got)
			}
		})
	}
}

// TestNameSetReadAfterGet: a lookup never uses a set of names, or a definition, read by a query that may have started
// before the lookup came. A change made on another node commits, its client is told, and the client asks this node,
// all before the change's notification reaches this node: had the lookup used a read under way since before the
// commit, it would answer "not found" for the new repository (and the old definition of a changed one).
func TestNameSetReadAfterGet(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	s := repo.NewStore(pool, box(t), nil, known)
	other := repo.NewStore(pool, box(t), nil, known) // another node, whose notifications this one has not seen
	if _, err := s.Create(ctx, &repo.Repository{Name: "changed", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	s.Forget()
	release, reading := make(chan struct{}), make(chan struct{})
	var once sync.Once
	s.SetNamesLoaded(func() {
		once.Do(func() {
			close(reading)
			<-release
		})
	})
	defer s.SetNamesLoaded(nil)
	first := make(chan error, 1)
	go func() {
		_, err := s.Get(ctx, "changed")
		first <- err
	}()
	<-reading // a read of the names is under way: its query is over
	if _, err := other.Create(ctx, &repo.Repository{Name: "created", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Update(ctx, "changed", &repo.Repository{Name: "changed", Format: "generic", Kind: repo.Local,
		Description: "after"}); err != nil {
		t.Fatal(err)
	}
	type got struct {
		r   *repo.Repository
		err error
	}
	created, changed := make(chan got, 1), make(chan got, 1)
	go func() { r, err := s.Get(ctx, "created"); created <- got{r, err} }()
	go func() { r, err := s.Get(ctx, "changed"); changed <- got{r, err} }()
	time.Sleep(200 * time.Millisecond) // both lookups wait, before the read under way ends
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if g := <-created; g.err != nil {
		t.Errorf("a repository created before the lookup, while a read of the names was under way: %v", g.err)
	}
	if g := <-changed; g.err != nil || g.r.Description != "after" {
		t.Errorf("a definition changed before the lookup, while a read of the names was under way: %+v %v", g.r, g.err)
	}
}

// After reading the set of names failed, Get does not try again on every lookup but for a while reads the
// database for each name (still never hiding a repository that exists), then tries again.
func TestNameSetBackoff(t *testing.T) {
	defer repo.SetNamesBackoff(300 * time.Millisecond)()
	ctx := context.Background()
	s := repo.NewStore(dbtest.New(t), box(t), nil, known)
	if _, err := s.Create(ctx, &repo.Repository{Name: "exists", Format: "generic", Kind: repo.Local}); err != nil {
		t.Fatal(err)
	}
	var fail sync.Mutex
	failing := true
	s.SetNamesErr(func() error {
		fail.Lock()
		defer fail.Unlock()
		if failing {
			return errors.New("connection refused")
		}
		return nil
	})
	s.Forget()
	before := s.NameLoads()
	for range 20 {
		if _, err := s.Get(ctx, "exists"); err != nil {
			t.Fatalf("while the names cannot be read: %v", err)
		}
		if _, err := s.Get(ctx, "missing"); !errors.Is(err, repo.ErrNotFound) {
			t.Fatalf("while the names cannot be read: %v", err)
		}
	}
	if got := s.NameLoads() - before; got != 1 {
		t.Errorf("40 lookups while reading the names fails tried %d times, want 1", got)
	}
	fail.Lock()
	failing = false
	fail.Unlock()
	time.Sleep(400 * time.Millisecond)
	if _, err := s.Get(ctx, "missing"); !errors.Is(err, repo.ErrNotFound) || s.NameCount() != 1 {
		t.Fatalf("after the backoff: %v, %d names", err, s.NameCount())
	}
	if got := s.NameLoads() - before; got != 2 {
		t.Errorf("after the backoff the names were read %d times in all, want 2", got)
	}
	// A change ends the backoff at once.
	s.SetNamesErr(func() error { return errors.New("connection refused") })
	s.Forget()
	s.Get(ctx, "missing") //nolint:errcheck // fails the read, starting a backoff
	s.SetNamesErr(nil)
	s.Forget()
	if _, err := s.Get(ctx, "missing"); !errors.Is(err, repo.ErrNotFound) || s.NameCount() != 1 {
		t.Fatalf("after a change during the backoff: %v, %d names", err, s.NameCount())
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
