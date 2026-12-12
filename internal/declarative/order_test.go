// SPDX-License-Identifier: Apache-2.0

package declarative

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestRepositoryOrder(t *testing.T) {
	virtual := func(name string, members ...string) repo.Repository {
		return repo.Repository{Name: name, Kind: repo.Virtual, Virtual: &repo.VirtualConfig{Members: members}}
	}
	local := func(name string) repo.Repository { return repo.Repository{Name: name, Kind: repo.Local} }
	names := func(rs []repo.Repository, order []int) []string {
		var out []string
		for _, i := range order {
			out = append(out, rs[i].Name)
		}
		return out
	}

	// Virtual repositories that include others come after them, wherever the document lists them.
	rs := []repo.Repository{virtual("all", "npm", "extra"), virtual("npm", "libs", "npmjs"), local("libs"),
		virtual("extra", "npm", "existing-elsewhere"), local("npmjs")}
	order, err := repositoryOrder(rs)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(rs, order); !slices.Equal(got, []string{"libs", "npmjs", "npm", "extra", "all"}) {
		t.Errorf("order = %v", got)
	}

	for name, bad := range map[string][]repo.Repository{
		"includes each other": {virtual("a", "b"), virtual("b", "c"), virtual("c", "a"), local("x")},
		"includes itself":     {virtual("a", "a")},
		"declared twice":      {local("a"), local("a")},
	} {
		if _, err := repositoryOrder(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v", name, err)
		} else if name == "includes each other" && !strings.Contains(err.Error(), "a -> b -> c -> a") {
			t.Errorf("cycle message: %v", err)
		}
	}
}
