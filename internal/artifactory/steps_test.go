// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// TestReadableSteps: a repository the caller may not read and one that does not exist are looked up in the same
// steps (the same lookups, then one permission check), so neither answers measurably faster than the other.
func TestReadableSteps(t *testing.T) {
	repos := map[string]*repo.Repository{
		"secret":        {Name: "secret", Kind: repo.Local, Format: "generic"},
		"hidden-mirror": {Name: "hidden-mirror", Kind: repo.Remote, Format: "npm"},
	}
	var steps []string
	h := New(Options{Aliases: map[string]string{"Secret-Local": "secret", "Gone-Local": "gone"}})
	h.get = func(_ context.Context, name string) (*repo.Repository, error) {
		steps = append(steps, "get")
		if rp, ok := repos[name]; ok {
			return rp, nil
		}
		return nil, fmt.Errorf("%w: %s", repo.ErrNotFound, name)
	}
	h.allowed = func(context.Context, *auth.Principal, *repo.Repository, string, auth.Action) (bool, error) {
		steps = append(steps, "allowed")
		return false, nil
	}
	p := &auth.Principal{User: &iam.User{Username: "dana"}}
	trace := func(key string) string {
		steps = nil
		rp, err := h.readable(httptest.NewRequest(http.MethodGet, "/", nil), p, key)
		if rp != nil || err != nil {
			t.Fatalf("%s: %v %v, want hidden", key, rp, err)
		}
		return strings.Join(steps, ",")
	}
	for hidden, missing := range map[string]string{
		"secret":              "no-such-repo", // by name
		"Secret-Local":        "Gone-Local",   // by alias (one naming a repository since deleted)
		"hidden-mirror-cache": "ghost-cache",  // by a remote's cache name
		"hidden-mirror":       "UPPER",        // a key that is no valid name
	} {
		if hs, ms := trace(hidden), trace(missing); hs != ms || !slices.Contains(strings.Split(hs, ","), "allowed") {
			t.Errorf("%s takes %q, %s takes %q: want the same steps, a permission check included", hidden, hs, missing, ms)
		}
	}
}
