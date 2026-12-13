// SPDX-License-Identifier: Apache-2.0

package repo_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestCanOverwrite(t *testing.T) {
	rules := []repo.OverwriteRule{
		{Pattern: "**/latest", Allow: true},
		{Pattern: "**/v*", Allow: false},
		{Pattern: "**/*-SNAPSHOT/**", Allow: true},
		{Pattern: "nightly/**", Allow: true},
		{Pattern: "nightly/keep/**", Allow: false}, // after nightly/**, so it never decides
		{Pattern: "releases/**", Allow: false},
	}
	for _, def := range []bool{false, true} {
		l := &repo.LocalConfig{AllowOverwrite: def, OverwriteRules: rules}
		for path, want := range map[string]bool{
			"team/app/latest":     true,
			"app/latest":          true,
			"latest":              true,  // "**/" may match nothing
			"team/app/v1.0":       false, // a v* tag is immutable even where overwrites are allowed
			"team/app/latest-dev": def,   // no rule: the default
			"com/example/lib/1.0-SNAPSHOT/lib-1.0-20260101.120000-1.jar": true,
			"com/example/lib/1.0/lib-1.0.jar":                            def,
			"nightly/build.tar.gz":                                       true,
			"nightly/a/b/c.zip":                                          true,
			"nightly/keep/x.zip":                                         true, // the first match wins
			"nightlyx/build.tar.gz":                                      def,
			"releases/1.0/app.zip":                                       false,
			"docs/readme.txt":                                            def,
		} {
			if got := l.CanOverwrite(path); got != want {
				t.Errorf("allowOverwrite %v: CanOverwrite(%q) = %v, want %v", def, path, got, want)
			}
		}
	}
	for _, def := range []bool{false, true} {
		if got := (&repo.LocalConfig{AllowOverwrite: def}).CanOverwrite("any/path"); got != def {
			t.Errorf("no rules: CanOverwrite = %v, want allowOverwrite %v", got, def)
		}
	}
	if (*repo.LocalConfig)(nil).CanOverwrite("a") {
		t.Error("a nil config allows overwrites")
	}
}

func TestOverwriteRulesStored(t *testing.T) {
	ctx := context.Background()
	s := repo.NewStore(dbtest.New(t), box(t), nil, known)
	rules := []repo.OverwriteRule{{Pattern: "nightly/**", Allow: true}, {Pattern: "**", Allow: false}}
	if _, err := s.Create(ctx, &repo.Repository{Name: "files", Format: "generic", Kind: repo.Local,
		Local: &repo.LocalConfig{AllowOverwrite: true, OverwriteRules: rules}}); err != nil {
		t.Fatal(err)
	}
	r, err := s.Get(ctx, "files")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Local.OverwriteRules, rules) || !r.Local.AllowOverwrite {
		t.Fatalf("stored local = %+v", r.Local)
	}
	c := r.Clone()
	c.Local.OverwriteRules[0].Allow = false
	if !r.Local.OverwriteRules[0].Allow {
		t.Error("Clone shares the overwrite rules")
	}

	for name, tc := range map[string]struct {
		pattern, want string
	}{
		"empty":      {"", "local.overwriteRules[1]: pattern \"\" must be non-empty and relative"},
		"absolute":   {"/nightly/**", "must be non-empty and relative"},
		"bad double": {"**.jar", "** must be a whole path segment"},
		"mid double": {"releases/**-final.zip", "** must be a whole path segment"},
		"trailing /": {"nightly/", `must not end with / (write "nightly/**"`},
		"backslash":  {`nightly\**`, "must use / to separate folders"},
		"empty seg":  {"nightly//a.zip", `must not have empty, "." or ".." segments`},
		"dot":        {"./nightly/**", "segments"},
		"dot dot":    {"nightly/../releases/**", "segments"},
		"dot end":    {"nightly/.", "segments"},
	} {
		bad := []repo.OverwriteRule{{Pattern: "ok/**", Allow: true}, {Pattern: tc.pattern}}
		_, err := s.Create(ctx, &repo.Repository{Name: "bad", Format: "generic", Kind: repo.Local,
			Local: &repo.LocalConfig{OverwriteRules: bad}})
		if !errors.Is(err, repo.ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Create = %v, want ErrInvalid containing %q", name, err, tc.want)
		}
		_, err = s.Update(ctx, "files", &repo.Repository{Local: &repo.LocalConfig{OverwriteRules: bad}})
		if !errors.Is(err, repo.ErrInvalid) {
			t.Errorf("%s: Update = %v, want ErrInvalid", name, err)
		}
	}
	r, err = s.Update(ctx, "files", &repo.Repository{Local: &repo.LocalConfig{}})
	if err != nil || len(r.Local.OverwriteRules) != 0 {
		t.Fatalf("clearing the rules: %+v, %v", r, err)
	}
}
