// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

// quickJSON is a quick search's answer, decoded.
type quickJSON struct {
	Results []struct {
		URI, DownloadURI, Repo, Path, Size, MimeType string
		Checksums                                    map[string]string
		Properties                                   map[string][]string
	}
}

// uris lists the results' storage URIs, without the server's prefix.
func (q quickJSON) uris() string {
	var out []string
	for _, r := range q.Results {
		_, rest, _ := strings.Cut(r.URI, "/artifactory/api/storage/")
		out = append(out, rest)
	}
	return strings.Join(out, " ")
}

func (w *filesWorld) quick(t *testing.T, want int, search, query string, hdr map[string]string) resp {
	t.Helper()
	return mustDo(t, want, "GET", w.url+"/artifactory/api/search/"+search+"?"+query, "", hdr)
}

func (w *filesWorld) quickSearch(t *testing.T, search, query string, hdr map[string]string) quickJSON {
	t.Helper()
	var out quickJSON
	w.quick(t, 200, search, query, hdr).json(t, &out)
	return out
}

// mavenFiles deploys a Maven artifact's files to libs, and a file at the same path to the generic files.
func mavenFiles(t *testing.T, w *filesWorld) {
	t.Helper()
	for _, p := range []string{"lib-1.0.jar", "lib-1.0-sources.jar", "lib-1.0.pom"} {
		mustDo(t, 201, "PUT", w.url+"/artifactory/libs/org/acme/lib/1.0/"+p, "maven "+p, admin)
	}
	mustDo(t, 201, "PUT", w.url+"/artifactory/libs/org/acme/other/2.0/other-2.0.jar", "other", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/files/org/acme/lib/1.0/lib-1.0.jar", "generic", admin)
}

// TestArtifactoryQuickSearch: the artifact, GAVC, property and checksum searches find the files the caller may read,
// named by the key the client used, in Artifactory's shape, with X-Result-Detail's info and properties.
func TestArtifactoryQuickSearch(t *testing.T) {
	w := newFilesWorld(t)
	aqlFiles(t, w)
	mavenFiles(t, w)
	mustDo(t, 201, "PUT", w.url+"/generic/pubfiles/open.bin", "open", admin)

	for _, c := range []struct {
		search, query string
		hdr           map[string]string
		want          string
	}{
		// A name without wildcards is a substring; with them, a pattern of the whole name.
		{"artifact", "name=one", w.dana, "files/a/one.txt"},
		{"artifact", "name=*.bin", w.dana, "gremote-cache/tool.bin parts/pub/x.bin pubfiles/open.bin"},
		{"artifact", "name=t?p.txt", w.dana, "files/top.txt"},
		{"artifact", "name=top&repos=Files-Local", w.dana, "Files-Local/top.txt"},
		{"artifact", "name=tool&repos=gremote", w.dana, "gremote-cache/tool.bin"},
		{"artifact", "name=tool&repos=files,%20gremote-cache", w.dana, "gremote-cache/tool.bin"},
		{"artifact", "name=lib&repos=libs-virt", w.dana, "libs/org/acme/lib/1.0/lib-1.0-sources.jar " +
			"libs/org/acme/lib/1.0/lib-1.0.jar libs/org/acme/lib/1.0/lib-1.0.pom"},
		{"artifact", "name=pkg", w.dana, "npmloc/pkg/-/pkg-1.0.0.tgz"}, // not npm's hidden _npm/pkg.json
		{"artifact", "name=.bin", nil, "pubfiles/open.bin"},            // anonymous: what anonymous read allows
		{"artifact", "name=.bin", w.danaRO, "gremote-cache/tool.bin parts/pub/x.bin pubfiles/open.bin"},
		// GAVC: Maven repositories only, by the layout.
		{"gavc", "g=org.acme&a=lib", w.dana, "libs/org/acme/lib/1.0/lib-1.0-sources.jar " +
			"libs/org/acme/lib/1.0/lib-1.0.jar libs/org/acme/lib/1.0/lib-1.0.pom"},
		{"gavc", "g=org.acme&a=lib&v=1.0&c=sources", w.dana, "libs/org/acme/lib/1.0/lib-1.0-sources.jar"},
		{"gavc", "v=2.0", w.dana, "libs/org/acme/other/2.0/other-2.0.jar"},
		{"gavc", "g=org.*&a=oth*", w.dana, "libs/org/acme/other/2.0/other-2.0.jar"},
		{"gavc", "g=org&a=lib", w.dana, ""},
		{"gavc", "a=lib&repos=files", w.dana, ""},
		// Properties: keys AND, a value list OR, a key without a value any value.
		{"prop", "team=infra", w.dana, "files/a/one.txt"},
		{"prop", "team=web,infra", w.dana, "files/a/one.txt"},
		{"prop", "team=", w.dana, "files/a/one.txt"},
		{"prop", "team", w.dana, "files/a/one.txt"},
		{"prop", "team=infra&stage=qa", w.dana, "files/a/one.txt"},
		{"prop", "team=infra&stage=prod", w.dana, ""},
		{"prop", "team=infra&repos=gremote", w.dana, ""},
		// Checksums, in either case.
		{"checksum", "sha1=" + sha1Hex([]byte("content of a/one.txt")), w.dana, "files/a/one.txt"},
		{"checksum", "md5=" + strings.ToUpper(md5Hex([]byte("content of a/one.txt"))), w.dana, "files/a/one.txt"},
		{"checksum", "sha256=" + sha256Hex([]byte("from upstream")), w.dana, "gremote-cache/tool.bin"},
		{"checksum", "sha256=" + sha256Hex([]byte("from upstream")) + "&repos=files", w.dana, ""},
		{"checksum", "sha1=" + sha1Hex([]byte("secret")), w.dana, ""},
		{"checksum", "sha1=" + sha1Hex([]byte("secret")), admin, "secret/s.bin"},
	} {
		if got := w.quickSearch(t, c.search, c.query, c.hdr).uris(); got != c.want {
			t.Errorf("%s?%s = %q, want %q", c.search, c.query, got, c.want)
		}
	}

	// Artifactory's media types, and the answer is never cached.
	for search, media := range map[string]string{
		"artifact?name=one": "ArtifactSearchResult",
		"gavc?a=lib":        "GavcSearchResult",
		"prop?team=infra":   "MetadataSearchResult",
		"checksum?sha1=" + strings.Repeat("a", 40): "ChecksumSearchResult",
	} {
		r := mustDo(t, 200, "GET", w.url+"/artifactory/api/search/"+search, "", w.dana)
		if ct := r.hdr.Get("Content-Type"); ct != "application/vnd.org.jfrog.artifactory.search."+media+"+json" ||
			r.hdr.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: headers %v", search, r.hdr)
		}
	}

	// X-Result-Detail adds the file information and the properties.
	content := []byte("content of a/one.txt")
	got := w.quickSearch(t, "prop", "team=infra", withHdr(w.dana, "X-Result-Detail", "info, properties"))
	if len(got.Results) != 1 {
		t.Fatalf("detail = %+v", got)
	}
	one := got.Results[0]
	if !strings.HasSuffix(one.URI, "/artifactory/api/storage/files/a/one.txt") ||
		!strings.HasSuffix(one.DownloadURI, "/artifactory/files/a/one.txt") || !strings.HasPrefix(one.URI, "https://") || one.Repo != "files" || one.Path != "/a/one.txt" ||
		one.Size != "20" || one.MimeType == "" || one.Checksums["sha1"] != sha1Hex(content) ||
		one.Checksums["md5"] != md5Hex(content) || one.Checksums["sha256"] != sha256Hex(content) ||
		strings.Join(one.Properties["team"], ",") != "infra" || strings.Join(one.Properties["stage"], ",") != "qa" {
		t.Errorf("detail = %+v", one)
	}
	got = w.quickSearch(t, "artifact", "name=top", withHdr(w.dana, "X-Result-Detail", "properties"))
	if len(got.Results) != 1 || got.Results[0].Properties != nil || got.Results[0].DownloadURI != "" {
		t.Errorf("properties of a file with none = %+v", got)
	}
	got = w.quickSearch(t, "artifact", "name=one", w.dana)
	if len(got.Results) != 1 || got.Results[0].Repo != "" || got.Results[0].Properties != nil {
		t.Errorf("no detail = %+v", got)
	}

	// Refusals, in Artifactory's error shape.
	for query, msg := range map[string]string{
		"artifact?repos=files":                    "name is required",
		"gavc?repos=libs":                         "at least one of g, a, v and c",
		"gavc?a=lib&specific=true":                "specific is not supported",
		"prop?repos=files":                        "at least one property",
		"checksum?repos=files":                    "exactly one of sha256, sha1 and md5",
		"checksum?sha1=abc":                       "sha1 must be 40 hex digits",
		"checksum?md5=" + strings.Repeat("g", 32): "md5 must be 32 hex digits",
		"checksum?sha1=" + strings.Repeat("a", 40) + "&md5=" + strings.Repeat("a", 32): "exactly one",
		"artifact?name=%zz": "percent-encoded",
	} {
		r := mustDo(t, 400, "GET", w.url+"/artifactory/api/search/"+query, "", w.dana)
		if m := jfrogError(t, r); !strings.Contains(m, msg) {
			t.Errorf("%s = %s, want %q", query, m, msg)
		}
	}
	r := mustDo(t, 400, "GET", w.url+"/artifactory/api/search/artifact?name=one", "", withHdr(w.dana, "X-Result-Detail", "stats"))
	if m := jfrogError(t, r); !strings.Contains(m, "X-Result-Detail") {
		t.Errorf("X-Result-Detail: stats = %s", m)
	}
	r = mustDo(t, 405, "POST", w.url+"/artifactory/api/search/artifact?name=one", "", w.dana)
	if r.hdr.Get("Allow") != "GET, HEAD" {
		t.Errorf("POST: Allow = %q", r.hdr.Get("Allow"))
	}

	// Bounds, as AQL's parser sets them: at most 16 property comparisons (a value, or a key with none), patterns of
	// at most 1024 bytes and 16 wildcards, keys of at most 128 bytes, and a query string of at most 8 KiB.
	var keys []string
	for i := range 17 {
		keys = append(keys, "k"+strings.Repeat("x", i)+"=v")
	}
	values := make([]string, 17)
	for i := range values {
		values[i] = "v" + strings.Repeat("x", i)
	}
	for query, msg := range map[string]string{
		"prop?" + strings.Join(keys, "&"):                               "at most 16 property values",
		"prop?" + strings.ReplaceAll(strings.Join(keys, "&"), "=v", ""): "at most 16 property values",
		"prop?team=" + strings.Join(values, ","):                        "at most 16 property values",
		"prop?" + strings.Repeat("k", 129) + "=v":                       "longer than 128 bytes",
		"prop?team=" + strings.Repeat("v", 1025):                        "longer than 1024 bytes",
		"artifact?name=" + strings.Repeat("n", 1025):                    "name is longer than 1024 bytes",
		"artifact?name=" + strings.Repeat("a*", 17):                     "name has more than 16 wildcards",
		"gavc?g=" + strings.Repeat("?", 17):                             "g has more than 16 wildcards",
		"gavc?a=lib&c=" + strings.Repeat("c", 1025):                     "c is longer than 1024 bytes",
		"artifact?name=x&repos=" + strings.Repeat("r", 8<<10):           "longer than 8192 bytes",
	} {
		r := mustDo(t, 400, "GET", w.url+"/artifactory/api/search/"+query, "", w.dana)
		if m := jfrogError(t, r); !strings.Contains(m, msg) {
			t.Errorf("%.60s… = %s, want %q", query, m, msg)
		}
	}
	// Right at the bounds, a search runs.
	w.quickSearch(t, "prop", strings.Join(keys[:16], "&"), w.dana)
	w.quickSearch(t, "artifact", "name="+strings.Repeat("a*", 16), w.dana)
}

// TestArtifactoryQuickSearchHiddenEqualsMissing: naming in repos= a repository the caller may not read answers byte
// for byte what naming one that does not exist answers, for every search, and its files never show.
func TestArtifactoryQuickSearchHiddenEqualsMissing(t *testing.T) {
	w := newFilesWorld(t)
	aqlFiles(t, w)
	queries := []string{
		"artifact?name=s&repos=%s",
		"artifact?name=*&repos=%s",
		"prop?team&repos=%s",
		"gavc?a=lib&repos=%s",
		"checksum?sha1=" + sha1Hex([]byte("secret")) + "&repos=%s",
		"checksum?sha1=" + sha1Hex([]byte("private")) + "&repos=%s",
	}
	for _, q := range queries {
		for _, caller := range []map[string]string{w.dana, w.danaRO, nil} {
			ref := mustDo(t, 200, "GET", w.url+"/artifactory/api/search/"+strings.Replace(q, "%s", "no-such-repo", 1), "", caller)
			for _, key := range []string{"secret", "secret-cache", "parts-cache", "npmvirt-cache", "ghost-cache",
				"UPPER", url.QueryEscape(strings.Repeat("x", 100))} {
				r := mustDo(t, 200, "GET", w.url+"/artifactory/api/search/"+strings.Replace(q, "%s", key, 1), "", caller)
				if !bytes.Equal(r.body, ref.body) || !sameHeaders(r.hdr, ref.hdr) {
					t.Errorf("%s: %s; a missing repository: %s", strings.Replace(q, "%s", key, 1), r.body, ref.body)
				}
			}
		}
	}
	// parts: dana may read pub/ only.
	if got := w.quickSearch(t, "checksum", "sha1="+sha1Hex([]byte("private"))+"&repos=parts", w.dana).uris(); got != "" {
		t.Errorf("a file outside dana's paths = %q", got)
	}
	if got := w.quickSearch(t, "artifact", "name=*&repos=parts", w.dana).uris(); got != "parts/pub/x.bin" {
		t.Errorf("parts for dana = %q", got)
	}
}
