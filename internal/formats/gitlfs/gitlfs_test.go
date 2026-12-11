// SPDX-License-Identifier: Apache-2.0

package gitlfs

import (
	"net/url"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestHrefAllowed(t *testing.T) {
	remote := func(u string, hosts ...string) *repo.Repository {
		return &repo.Repository{Remote: &repo.RemoteConfig{URL: u, FileHosts: hosts}}
	}
	hf := remote("https://huggingface.co/acme/model.git/info/lfs")
	for _, c := range []struct {
		rp   *repo.Repository
		href string
		want bool
	}{
		{hf, "https://huggingface.co/x", true},
		{hf, "http://huggingface.co/x", false}, // no downgrade
		{hf, "https://us.aws.cdn.hf.co/xet-bridge-us/x", true},
		{hf, "https://cdn-lfs.huggingface.co/x", true},
		{hf, "https://evilhf.co/x", false},
		{hf, "https://registry.example.org/x", false},
		{remote("https://huggingface.co/x", "registry.example.org"), "https://us.aws.cdn.hf.co/x", false}, // fileHosts replace the defaults
		{remote("https://lfs.example.org/info/lfs", "objects.example.org"), "https://objects.example.org/x", true},
		{remote("https://lfs.example.org/info/lfs", "objects.example.org"), "http://objects.example.org/x", false},
		{remote("http://192.0.2.10:8080/info/lfs"), "http://192.0.2.10:8080/objects/x", true},
		{remote("http://192.0.2.10:8080/info/lfs"), "http://192.0.2.11/objects/x", false},
	} {
		u, err := url.Parse(c.href)
		if err != nil {
			t.Fatal(err)
		}
		if got := hrefAllowed(c.rp, u); got != c.want {
			t.Errorf("hrefAllowed(%s, %s) = %v, want %v", c.rp.Remote.URL, c.href, got, c.want)
		}
	}
}

func TestLockID(t *testing.T) {
	a, b := lockID("a.bin"), lockID("dir/a.bin")
	if a == b || !validLockID(a) || !validLockID(b) || lockID("a.bin") != a {
		t.Errorf("lockID: %s %s", a, b)
	}
	for _, id := range []string{"", strings.ToUpper(a), a[:39], a + "0", "../" + a[3:], strings.Repeat("g", 40)} {
		if validLockID(id) {
			t.Errorf("validLockID(%q) = true", id)
		}
	}
}

func TestObjectPath(t *testing.T) {
	oid := strings.Repeat("ab", 32)
	if got := objectPath(oid); got != "objects/ab/ab/"+oid {
		t.Errorf("objectPath = %s", got)
	}
}
