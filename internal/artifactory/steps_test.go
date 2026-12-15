// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// TestReadableSteps: a repository the caller may not read and one that does not exist are looked up in the same
// steps (the same lookups, one permission check, and as many lookups of a name in the database: the store makes one
// for a valid name it does not know, and the handler one for a repository it hides), so neither answers measurably
// faster than the other.
func TestReadableSteps(t *testing.T) {
	repos := map[string]*repo.Repository{
		"secret":        {Name: "secret", Kind: repo.Local, Format: "generic"},
		"hidden-mirror": {Name: "hidden-mirror", Kind: repo.Remote, Format: "npm"},
		"open":          {Name: "open", Kind: repo.Local, Format: "generic"},
		"all":           {Name: "all", Kind: repo.Virtual, Format: "generic"},
		"cellar-cache":  {Name: "cellar-cache", Kind: repo.Local, Format: "generic"},
	}
	var steps []string
	h := New(Options{Aliases: map[string]string{"Secret-Local": "secret", "Gone-Local": "gone",
		"vault-cache": "secret", "lost-cache": "gone"}})
	h.get = func(_ context.Context, name string) (*repo.Repository, error) {
		steps = append(steps, "get")
		if rp, ok := repos[name]; ok {
			return rp, nil
		}
		if repo.ValidName(name) {
			steps = append(steps, "exists") // as repo.Store.Get does, for a name outside its set
		}
		return nil, fmt.Errorf("%w: %s", repo.ErrNotFound, name)
	}
	h.exists = func(context.Context, string) (bool, error) {
		steps = append(steps, "exists")
		return true, nil
	}
	h.allowed = func(_ context.Context, _ *auth.Principal, rp *repo.Repository, _ string, _ auth.Action) (bool, error) {
		steps = append(steps, "allowed")
		return rp.Name == "open" || rp.Name == "all", nil
	}
	p := &auth.Principal{User: &iam.User{Username: "dana"}}
	trace := func(key string) string {
		steps = nil
		rp, err := h.readable(httptest.NewRequest(http.MethodGet, "/", nil), p, key)
		if rp != nil || err != nil {
			t.Fatalf("%s: %v %v, want hidden", key, rp, err)
		}
		slices.Sort(steps) // the order does not change the time taken
		return strings.Join(steps, ",")
	}
	for hidden, missing := range map[string]string{
		"secret":              "no-such-repo", // by name
		"Secret-Local":        "Gone-Local",   // by alias (one naming a repository since deleted)
		"hidden-mirror-cache": "ghost-cache",  // by a remote's cache name
		"hidden-mirror":       "no-such-mirror",
		// <name>-cache of a repository that is no remote names nothing, whether <name> exists, is readable or not.
		"secret-cache": "ghost-cache",
		"open-cache":   "ghost-cache",
		"all-cache":    "ghost-cache",
		"vault-cache":  "lost-cache", // aliases ending in -cache
	} {
		if hs, ms := trace(hidden), trace(missing); hs != ms || !slices.Contains(strings.Split(hs, ","), "allowed") ||
			!slices.Contains(strings.Split(hs, ","), "exists") {
			t.Errorf("%s takes %q, %s takes %q: want the same steps, a permission check included", hidden, hs, missing, ms)
		}
	}
	// Every key ending in -cache that answers as missing makes as many lookups of a name in the database: an alias,
	// and a repository really called <name>-cache, too (they skip a lookup answered from memory, not one of these).
	lookups := func(key string) int { return strings.Count(trace(key), "exists") }
	want := lookups("ghost-cache")
	for _, key := range []string{"secret-cache", "open-cache", "all-cache", "hidden-mirror-cache", "vault-cache",
		"lost-cache", "cellar-cache"} {
		if n := lookups(key); n != want || want != 2 {
			t.Errorf("%s makes %d lookups of a name, ghost-cache %d: want 2 each", key, n, want)
		}
	}
}

// TestReadableByDigestSteps: a checksum deploy looks for the content only in the repositories the caller may read,
// in one query: how many copies are stored where the caller may not read changes neither the steps nor the answer.
// In a repository the caller may read in part, a copy outside the grant is checked and passed over.
func TestReadableByDigestSteps(t *testing.T) {
	const digest = "sha256:" + "ab"
	repos := []*repo.Repository{
		{ID: 1, Name: "open", Kind: repo.Local, Format: "generic"},
		{ID: 2, Name: "secret", Kind: repo.Local, Format: "generic"},
		{ID: 3, Name: "parts", Kind: repo.Local, Format: "generic"},
		{ID: 4, Name: "all", Kind: repo.Virtual, Format: "generic"},
	}
	// The caller may read open, parts under pub/ only, and not secret.
	readable := func(rp *repo.Repository, path string) bool {
		switch rp.Name {
		case "open", "all":
			return true
		case "parts":
			return path == "" || strings.HasPrefix(path, "pub/")
		}
		return false
	}
	run := func(hidden int, stored []*artifact.Artifact) (string, *artifact.Artifact, error) {
		var steps []string
		h := New(Options{})
		h.list = func(context.Context) ([]*repo.Repository, error) {
			steps = append(steps, "list")
			return repos, nil
		}
		h.allowed = func(_ context.Context, _ *auth.Principal, rp *repo.Repository, path string, _ auth.Action) (bool, error) {
			steps = append(steps, "allowed "+rp.Name+":"+path)
			return readable(rp, path), nil
		}
		all := slices.Clone(stored)
		for i := range hidden {
			all = append(all, &artifact.Artifact{ID: int64(100 + i), RepositoryID: 2, Path: fmt.Sprintf("s/%d", i), Digest: digest})
		}
		h.byDigest = func(_ context.Context, d string, ids []int64, limit int) ([]*artifact.Artifact, error) {
			steps = append(steps, fmt.Sprintf("byDigest %v %d", ids, limit))
			var out []*artifact.Artifact
			for _, a := range all {
				if a.Digest == d && slices.Contains(ids, a.RepositoryID) && len(out) < limit {
					out = append(out, a)
				}
			}
			return out, nil
		}
		a, err := h.readableByDigest(httptest.NewRequest(http.MethodPut, "/", nil), &auth.Principal{}, digest)
		return strings.Join(steps, ","), a, err
	}
	privCopy := &artifact.Artifact{ID: 1, RepositoryID: 3, Path: "priv/x", Digest: digest}
	pubCopy := &artifact.Artifact{ID: 2, RepositoryID: 3, Path: "pub/x", Digest: digest}
	for _, stored := range [][]*artifact.Artifact{nil, {privCopy}, {privCopy, pubCopy}} {
		steps0, a0, err0 := run(0, stored)
		steps50, a50, err50 := run(50, stored)
		if steps0 != steps50 || a0 != a50 || !errors.Is(err0, errChecksumUnknown) && err0 != nil || (err0 == nil) != (err50 == nil) {
			t.Errorf("no hidden copy: %s -> %v %v; fifty: %s -> %v %v", steps0, a0, err0, steps50, a50, err50)
		}
		if strings.Count(steps0, "byDigest") != 1 || !strings.Contains(steps0, "byDigest [1 3] 1000") {
			t.Errorf("steps %s: want one query, in the repositories the caller may read", steps0)
		}
		want := (*artifact.Artifact)(nil)
		if len(stored) == 2 {
			want = pubCopy
		}
		if a0 != want || (want == nil) != errors.Is(err0, errChecksumUnknown) {
			t.Errorf("stored %v: found %v %v, want %v", stored, a0, err0, want)
		}
	}
}
