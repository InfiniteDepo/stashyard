// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"strconv"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/config"
)

// TestArtifactoryRateLimit: each caller has its own bucket for every request under the prefix and a smaller one
// for api/search/*; past either, the answer is Artifactory's 429 with Retry-After.
func TestArtifactoryRateLimit(t *testing.T) {
	n := clusterWith(t, 1, func(c *config.Config) {
		artifactoryOn(nil)(c)
		c.Artifactory.Rate = config.ArtifactoryRate{PerSecond: 1, Burst: 6}
		c.Artifactory.Search.Rate = config.ArtifactoryRate{PerSecond: 1, Burst: 2}
	})[0]
	base := n.url + "/artifactory"
	search := base + "/api/search/checksum?sha1=" + strings.Repeat("a", 40)

	// refusedAt makes up to max requests and returns the 1-based index of the first 429 (0 for none). The rate is
	// 1/s, so a slow run may see one more allowed than the burst, never fewer.
	refusedAt := func(url string, hdr map[string]string, max int) int {
		t.Helper()
		for i := 1; i <= max; i++ {
			r := do(t, "GET", url, nil, hdr)
			if r.code == 429 {
				if msg := jfrogError(t, r); msg != "too many requests" {
					t.Errorf("429 message %q", msg)
				}
				if s, err := strconv.Atoi(r.hdr.Get("Retry-After")); err != nil || s < 1 {
					t.Errorf("Retry-After = %q", r.hdr.Get("Retry-After"))
				}
				return i
			}
		}
		return 0
	}

	// Searches: anonymous callers get 2, by address.
	if i := refusedAt(search, nil, 5); i < 3 {
		t.Fatalf("anonymous search refused at request %d, want after the burst of 2", i)
	}
	// Another caller has its own buckets.
	if i := refusedAt(search, admin, 5); i < 3 {
		t.Fatalf("admin search refused at request %d, want after the burst of 2", i)
	}
	// Every request under the prefix counts against the larger bucket: the admin made 3 or 4 searches (the
	// refused one counts), so about 3 more requests are left of 6.
	if i := refusedAt(base+"/api/system/ping", admin, 8); i < 3 || i > 6 {
		t.Fatalf("admin ping refused at request %d, want about the 4th", i)
	}
	// Outside the prefix, nothing is limited.
	for range 3 {
		mustDo(t, 200, "GET", n.url+"/api/v1/system/info", "", admin)
	}
}

// TestArtifactoryRateLimitDefaults: at the default limits, one service account (one key, as a CI system uses) gets
// through a JFrog CLI download spec of 50 patterns, which sends one AQL query per pattern back to back, and its
// downloads and other requests under the prefix are not limited per caller at all.
func TestArtifactoryRateLimitDefaults(t *testing.T) {
	n := clusterWith(t, 1, func(c *config.Config) {
		artifactoryOn(nil)(c)
		d := config.Default()
		c.Artifactory.Rate, c.Artifactory.Search.Rate = d.Artifactory.Rate, d.Artifactory.Search.Rate
	})[0]
	base := n.url + "/artifactory"
	for i := range 50 {
		query := `items.find({"repo":"no-such-repo","name":{"$match":"pattern-` + strconv.Itoa(i) + `-*"}})`
		if r := do(t, "POST", base+"/api/search/aql", strings.NewReader(query), withHdr(admin, "Content-Type", "text/plain")); r.code != 200 {
			t.Fatalf("search %d of the spec: %d %s", i+1, r.code, r.body)
		}
	}
	for i := range 1000 {
		if r := do(t, "GET", base+"/api/system/ping", nil, admin); r.code != 200 {
			t.Fatalf("request %d under the prefix: %d %s", i+1, r.code, r.body)
		}
	}
}
