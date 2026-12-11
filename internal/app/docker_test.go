// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
)

const (
	ociManifest = "application/vnd.oci.image.manifest.v1+json"
	ociIndex    = "application/vnd.oci.image.index.v1+json"
)

// pushBlob uploads content as a blob of name in one POST and returns its digest.
func pushBlob(t *testing.T, base, name string, content []byte, hdr map[string]string) string {
	t.Helper()
	d := "sha256:" + sum(content)
	r := do(t, "POST", base+"/v2/"+name+"/blobs/uploads/?digest="+d, bytes.NewReader(content), hdr)
	if r.code != http.StatusCreated || r.hdr.Get("Docker-Content-Digest") != d {
		t.Fatalf("push blob: %d %s", r.code, r.body)
	}
	return d
}

// imageManifest builds an OCI image manifest for a config and layers.
func imageManifest(config string, configSize int, layers map[string]int, extra map[string]any) []byte {
	m := map[string]any{
		"schemaVersion": 2, "mediaType": ociManifest,
		"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": config, "size": configSize},
	}
	var ls []map[string]any
	for d, size := range layers {
		ls = append(ls, map[string]any{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": d, "size": size})
	}
	m["layers"] = ls
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return b
}

func with(h map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range h {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

func TestDockerRegistry(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"containers","format":"docker","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"frozen","format":"docker","kind":"local"}`)

	// The version check sends anonymous clients to the token service, and welcomes authenticated ones.
	if r := do(t, "GET", a+"/v2/", nil, nil); r.code != 401 ||
		r.hdr.Get("WWW-Authenticate") != `Bearer realm="`+a+`/v2/token",service="stashyard"` {
		t.Fatalf("anonymous ping = %d %v", r.code, r.hdr)
	}
	if r := do(t, "GET", a+"/v2/", nil, admin); r.code != 200 || r.hdr.Get("Docker-Distribution-API-Version") != "registry/2.0" {
		t.Fatalf("ping = %d %v", r.code, r.hdr)
	}

	// Monolithic blob pushes, then a chunked one across both nodes.
	config := []byte(`{"architecture":"amd64","os":"linux"}`)
	cfgDigest := pushBlob(t, a, "containers/team/app", config, admin)
	layer1 := bytes.Repeat([]byte("layer one "), 1000)
	l1 := pushBlob(t, a, "containers/team/app", layer1, admin)

	layer2 := bytes.Repeat([]byte("chunked layer "), 5000)
	l2 := "sha256:" + sum(layer2)
	r := mustDo(t, 202, "POST", a+"/v2/containers/team/app/blobs/uploads/", "", admin)
	loc := r.hdr.Get("Location")
	if !strings.HasPrefix(loc, "/v2/containers/team/app/blobs/uploads/") {
		t.Fatalf("upload location = %q", loc)
	}
	half := len(layer2) / 2
	r = do(t, "PATCH", a+loc, bytes.NewReader(layer2[:half]), with(admin, "Content-Range", fmt.Sprintf("0-%d", half-1)))
	if r.code != 202 || r.hdr.Get("Range") != fmt.Sprintf("0-%d", half-1) {
		t.Fatalf("patch 1 = %d %v %s", r.code, r.hdr, r.body)
	}
	// A chunk at the wrong offset is refused with the current range; the next node continues the upload.
	if r := do(t, "PATCH", b+loc, bytes.NewReader(layer2[half:]), with(admin, "Content-Range", "5-10")); r.code != 416 {
		t.Fatalf("bad offset = %d %s", r.code, r.body)
	}
	mustDo(t, 204, "GET", b+loc, "", admin)
	r = do(t, "PATCH", b+loc, bytes.NewReader(layer2[half:]), with(admin, "Content-Range", fmt.Sprintf("%d-%d", half, len(layer2)-1)))
	if r.code != 202 {
		t.Fatalf("patch 2 = %d %s", r.code, r.body)
	}
	mustDo(t, 400, "PUT", a+loc+"?digest=sha256:"+strings.Repeat("0", 64), "", admin)
	r = mustDo(t, 201, "PUT", a+loc+"?digest="+l2, "", admin)
	if r.hdr.Get("Docker-Content-Digest") != l2 {
		t.Errorf("finish = %v", r.hdr)
	}
	mustDo(t, 404, "GET", a+loc, "", admin) // finished sessions are gone

	// A manifest that names a missing blob is refused; a complete one is stored and tagged.
	missing := imageManifest(cfgDigest, len(config), map[string]int{"sha256:" + strings.Repeat("1", 64): 1}, nil)
	if r := do(t, "PUT", a+"/v2/containers/team/app/manifests/v1", bytes.NewReader(missing), with(admin, "Content-Type", ociManifest)); r.code != 400 || !strings.Contains(string(r.body), "MANIFEST_BLOB_UNKNOWN") {
		t.Fatalf("missing blob = %d %s", r.code, r.body)
	}
	man := imageManifest(cfgDigest, len(config), map[string]int{l1: len(layer1), l2: len(layer2)}, nil)
	md := "sha256:" + sum(man)
	r = do(t, "PUT", a+"/v2/containers/team/app/manifests/v1", bytes.NewReader(man), with(admin, "Content-Type", ociManifest))
	if r.code != 201 || r.hdr.Get("Docker-Content-Digest") != md {
		t.Fatalf("put manifest = %d %s", r.code, r.body)
	}

	// Pulls work anonymously on the other node, by tag and by digest, with HEAD and ranges.
	for _, ref := range []string{"v1", md} {
		r := mustDo(t, 200, "GET", b+"/v2/containers/team/app/manifests/"+ref, "", nil)
		if !bytes.Equal(r.body, man) || r.hdr.Get("Content-Type") != ociManifest || r.hdr.Get("Docker-Content-Digest") != md {
			t.Errorf("get manifest %s = %v", ref, r.hdr)
		}
	}
	mustDo(t, 200, "HEAD", b+"/v2/containers/team/app/manifests/v1", "", nil)

	// The token service: an anonymous token pulls what anonymous users may, on any node; a token for credentials
	// acts as them; bad credentials and tampered or foreign tokens are refused.
	var tok struct {
		Token     string `json:"token"`
		ExpiresIn int    `json:"expires_in"`
	}
	mustDo(t, 200, "GET", a+"/v2/token?service=stashyard&scope=repository:containers/team/app:pull", "", nil).json(t, &tok)
	if !strings.HasPrefix(tok.Token, "sydk.") || tok.ExpiresIn != 3600 {
		t.Fatalf("token = %+v", tok)
	}
	anon := map[string]string{"Authorization": "Bearer " + tok.Token}
	mustDo(t, 200, "GET", b+"/v2/containers/team/app/manifests/v1", "", anon)
	if r := do(t, "PUT", b+"/v2/containers/team/app/manifests/anon", bytes.NewReader(man), with(anon, "Content-Type", ociManifest)); r.code != 401 ||
		!strings.HasPrefix(r.hdr.Get("WWW-Authenticate"), "Bearer ") {
		t.Errorf("anonymous push = %d %v", r.code, r.hdr)
	}
	mustDo(t, 401, "GET", a+"/v2/token", "", map[string]string{"Authorization": "Basic " + basic("admin", "wrong")})
	mustDo(t, 200, "GET", a+"/v2/token", "", admin).json(t, &tok)
	mustDo(t, 200, "GET", b+"/v2/", "", map[string]string{"Authorization": "Bearer " + tok.Token})
	mustDo(t, 401, "GET", b+"/v2/containers/team/app/manifests/v1", "", map[string]string{"Authorization": "Bearer sydk.v1:AAAA:BBBB"})
	if r := mustDo(t, 200, "GET", b+"/v2/containers/team/app/blobs/"+l2, "", nil); !bytes.Equal(r.body, layer2) {
		t.Error("chunked layer content differs")
	}
	if r := do(t, "GET", b+"/v2/containers/team/app/blobs/"+l1, nil, map[string]string{"Range": "bytes=0-4"}); r.code != 206 || string(r.body) != "layer" {
		t.Errorf("range = %d %q", r.code, r.body)
	}
	if r := do(t, "GET", b+"/v2/containers/team/app/manifests/nope", nil, nil); r.code != 404 || !strings.Contains(string(r.body), "MANIFEST_UNKNOWN") {
		t.Errorf("unknown tag = %d %s", r.code, r.body)
	}
	if r := do(t, "GET", b+"/v2/containers/Bad/manifests/v1", nil, nil); r.code != 400 || !strings.Contains(string(r.body), "NAME_INVALID") {
		t.Errorf("bad name = %d %s", r.code, r.body)
	}
	if r := do(t, "GET", b+"/v2/nowhere/app/manifests/v1", nil, nil); r.code != 404 || !strings.Contains(string(r.body), "NAME_UNKNOWN") {
		t.Errorf("unknown repo = %d %s", r.code, r.body)
	}
	// Pushing needs credentials: anonymous gets a challenge.
	if r := do(t, "POST", a+"/v2/containers/team/app/blobs/uploads/", nil, nil); r.code != 401 || r.hdr.Get("WWW-Authenticate") == "" {
		t.Errorf("anonymous push = %d %v", r.code, r.hdr)
	}

	// A multi-arch index over the image, a second tag, then tag listing with pagination.
	index, _ := json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": ociIndex, "manifests": []map[string]any{
		{"mediaType": ociManifest, "digest": md, "size": len(man), "platform": map[string]string{"os": "linux", "architecture": "amd64"}},
	}})
	mustDo(t, 201, "PUT", a+"/v2/containers/team/app/manifests/latest", string(index), with(admin, "Content-Type", ociIndex))
	mustDo(t, 201, "PUT", a+"/v2/containers/team/app/manifests/v2", string(man), with(admin, "Content-Type", ociManifest))
	var tags struct {
		Name string
		Tags []string
	}
	mustDo(t, 200, "GET", b+"/v2/containers/team/app/tags/list", "", nil).json(t, &tags)
	if tags.Name != "containers/team/app" || strings.Join(tags.Tags, ",") != "latest,v1,v2" {
		t.Errorf("tags = %+v", tags)
	}
	r = mustDo(t, 200, "GET", b+"/v2/containers/team/app/tags/list?n=2", "", nil)
	r.json(t, &tags)
	if strings.Join(tags.Tags, ",") != "latest,v1" || !strings.Contains(r.hdr.Get("Link"), "last=v1") {
		t.Errorf("page 1 = %+v %v", tags, r.hdr)
	}
	mustDo(t, 200, "GET", b+"/v2/containers/team/app/tags/list?n=2&last=v1", "", nil).json(t, &tags)
	if strings.Join(tags.Tags, ",") != "v2" {
		t.Errorf("page 2 = %+v", tags)
	}

	// A signature referring to the image is listed by the referrers API.
	sigCfg := []byte("{}")
	sc := pushBlob(t, a, "containers/team/app", sigCfg, admin)
	sig := imageManifest(sc, len(sigCfg), nil, map[string]any{
		"artifactType": "application/vnd.dev.cosign.simplesigning.v1+json",
		"subject":      map[string]any{"mediaType": ociManifest, "digest": md, "size": len(man)},
	})
	sd := "sha256:" + sum(sig)
	r = mustDo(t, 201, "PUT", a+"/v2/containers/team/app/manifests/"+sd, string(sig), with(admin, "Content-Type", ociManifest))
	if r.hdr.Get("OCI-Subject") != md {
		t.Errorf("OCI-Subject = %q", r.hdr.Get("OCI-Subject"))
	}
	var refs struct {
		MediaType string
		Manifests []struct{ Digest, ArtifactType string }
	}
	mustDo(t, 200, "GET", b+"/v2/containers/team/app/referrers/"+md, "", nil).json(t, &refs)
	if refs.MediaType != ociIndex || len(refs.Manifests) != 1 || refs.Manifests[0].Digest != sd ||
		refs.Manifests[0].ArtifactType != "application/vnd.dev.cosign.simplesigning.v1+json" {
		t.Errorf("referrers = %+v", refs)
	}
	mustDo(t, 200, "GET", b+"/v2/containers/team/app/referrers/"+md+"?artifactType=other", "", nil).json(t, &refs)
	if len(refs.Manifests) != 0 {
		t.Errorf("filtered referrers = %+v", refs)
	}

	// Cross-repository mount links the layer without uploading it; an unreadable source falls back to an upload.
	r = mustDo(t, 201, "POST", a+"/v2/frozen/copy/blobs/uploads/?mount="+l2+"&from=containers/team/app", "", admin)
	if r.hdr.Get("Docker-Content-Digest") != l2 {
		t.Errorf("mount = %v", r.hdr)
	}
	mustDo(t, 202, "POST", a+"/v2/frozen/copy/blobs/uploads/?mount="+l2+"&from=nowhere/app", "", admin)
	if r := mustDo(t, 200, "GET", a+"/v2/frozen/copy/blobs/"+l2, "", admin); !bytes.Equal(r.body, layer2) {
		t.Error("mounted content differs")
	}

	// Tags are immutable where overwrites are off.
	pushBlob(t, a, "frozen/copy", config, admin)
	pushBlob(t, a, "frozen/copy", layer1, admin)
	mustDo(t, 201, "PUT", a+"/v2/frozen/copy/manifests/1.0", string(man), with(admin, "Content-Type", ociManifest))
	other := imageManifest(cfgDigest, len(config), map[string]int{l1: len(layer1)}, nil)
	mustDo(t, 201, "PUT", a+"/v2/frozen/copy/manifests/1.0", string(man), with(admin, "Content-Type", ociManifest)) // same digest
	if r := do(t, "PUT", a+"/v2/frozen/copy/manifests/1.0", bytes.NewReader(other), with(admin, "Content-Type", ociManifest)); r.code != 409 {
		t.Errorf("retag = %d %s", r.code, r.body)
	}

	// Deleting a tag keeps the manifest; deleting the manifest removes the tags pointing at it.
	mustDo(t, 202, "DELETE", a+"/v2/containers/team/app/manifests/v2", "", admin)
	mustDo(t, 404, "GET", a+"/v2/containers/team/app/manifests/v2", "", nil)
	mustDo(t, 200, "GET", a+"/v2/containers/team/app/manifests/v1", "", nil)
	mustDo(t, 202, "DELETE", a+"/v2/containers/team/app/manifests/"+md, "", admin)
	mustDo(t, 404, "GET", a+"/v2/containers/team/app/manifests/v1", "", nil)
	mustDo(t, 404, "GET", a+"/v2/containers/team/app/manifests/"+md, "", nil)

	// Portal listings show images and tags, not the manifests and layers behind them.
	var tree struct{ Entries []struct{ Name string } }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/containers/tree?path=team/app", "", admin).json(t, &tree)
	if len(tree.Entries) != 1 || tree.Entries[0].Name != "_tags" {
		t.Errorf("image folder = %+v", tree)
	}
	var found struct{ Results []struct{ Path string } }
	mustDo(t, 200, "GET", a+"/api/v1/search?q=team/app&repository=containers", "", admin).json(t, &found)
	for _, h := range found.Results {
		if !strings.Contains(h.Path, "/_tags/") {
			t.Errorf("search shows %s", h.Path)
		}
	}
	if len(found.Results) == 0 {
		t.Error("search found no tags")
	}

	// Virtual repositories pull through their members and push to the deploy target.
	createRepo(t, a, `{"name":"all","format":"docker","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["frozen","containers"],"defaultDeploy":"containers"}}`)
	mustDo(t, 200, "GET", b+"/v2/all/copy/manifests/1.0", "", admin)
	mustDo(t, 200, "GET", b+"/v2/all/copy/blobs/"+l2, "", admin)
	vd := pushBlob(t, b, "all/pushed", []byte("via virtual"), admin)
	mustDo(t, 200, "GET", a+"/v2/containers/pushed/blobs/"+vd, "", nil)

	// A remote repository pulls through a token-authenticated upstream (the first node behind a fake token
	// service), caches what it fetched, and keeps serving the cache when the upstream goes away.
	var tokens, upstreamHits atomic.Int32
	target, _ := url.Parse(a)
	proxy := httputil.NewSingleHostReverseProxy(target)
	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			if r.URL.Query().Get("scope") != "repository:containers/team/app:pull" {
				http.Error(w, "bad scope "+r.URL.Query().Get("scope"), http.StatusBadRequest)
				return
			}
			tokens.Add(1)
			_, _ = w.Write([]byte(`{"token":"good","expires_in":300}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer good" {
			w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/token",service="test",scope="repository:containers/team/app:pull"`, upstream.URL))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		upstreamHits.Add(1)
		r.Header.Del("Authorization")
		proxy.ServeHTTP(w, r)
	}))
	defer upstream.Close()
	mustDo(t, 201, "PUT", a+"/v2/containers/team/app/manifests/v3", string(man), with(admin, "Content-Type", ociManifest))
	createRepo(t, a, `{"name":"hub","format":"docker","kind":"remote","anonymousRead":true,"remote":{"url":"`+upstream.URL+`"}}`)
	r = mustDo(t, 200, "GET", b+"/v2/hub/containers/team/app/manifests/v3", "", nil)
	if !bytes.Equal(r.body, man) || tokens.Load() != 1 {
		t.Fatalf("remote manifest = %s, tokens %d", r.body, tokens.Load())
	}
	if r := mustDo(t, 200, "GET", a+"/v2/hub/containers/team/app/blobs/"+l2, "", nil); !bytes.Equal(r.body, layer2) {
		t.Error("remote layer differs")
	}
	hits := upstreamHits.Load()
	mustDo(t, 200, "GET", b+"/v2/hub/containers/team/app/manifests/v3", "", nil) // fresh tag: from the cache
	mustDo(t, 200, "GET", b+"/v2/hub/containers/team/app/blobs/"+l2, "", nil)
	if upstreamHits.Load() != hits {
		t.Errorf("cached pulls reached the upstream (%d -> %d)", hits, upstreamHits.Load())
	}
	mustDo(t, 200, "GET", b+"/v2/hub/containers/team/app/tags/list", "", nil).json(t, &tags)
	if !strings.Contains(strings.Join(tags.Tags, ","), "v3") {
		t.Errorf("remote tags = %+v", tags)
	}
	upstream.Close()
	mustDo(t, 200, "GET", a+"/v2/hub/containers/team/app/manifests/v3", "", nil)
	mustDo(t, 200, "GET", a+"/v2/hub/containers/team/app/blobs/"+l2, "", nil)
	if r := do(t, "GET", a+"/v2/hub/containers/team/app/manifests/never", nil, nil); r.code == 200 {
		t.Errorf("uncached tag with the upstream down = %d", r.code)
	}

	// Remote and virtual repositories refuse pushes.
	if r := do(t, "POST", a+"/v2/hub/x/blobs/uploads/", nil, admin); r.code != 405 {
		t.Errorf("push to remote = %d %s", r.code, r.body)
	}
}

// TestDockerCleanup runs a tag-based cleanup (requirements §3.1): the rule selects tags, and the manifests,
// referrers and layers only the deleted tags used go with them, while shared layers stay.
func TestDockerCleanup(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"imgs","format":"docker","kind":"local","cleanup":{
		"rules":[{"name":"base","paths":["base/**"],"action":"keep"}],
		"default":{"action":"cleanup","keepLatest":1}}}`)
	config := []byte(`{"os":"linux"}`)
	push := func(image, tag string, layers ...[]byte) (string, map[string]int) {
		cfg := pushBlob(t, a, "imgs/"+image, config, admin)
		ls := map[string]int{}
		for _, l := range layers {
			ls[pushBlob(t, a, "imgs/"+image, l, admin)] = len(l)
		}
		man := imageManifest(cfg, len(config), ls, nil)
		mustDo(t, 201, "PUT", a+"/v2/imgs/"+image+"/manifests/"+tag, string(man), with(admin, "Content-Type", ociManifest))
		return "sha256:" + sum(man), ls
	}
	shared := bytes.Repeat([]byte("shared "), 500)
	only1 := bytes.Repeat([]byte("only in v1 "), 500)
	v1, _ := push("app", "v1", shared, only1)
	push("app", "v2", shared, bytes.Repeat([]byte("only in v2 "), 500))
	push("base", "old", only1)
	// A signature of v1 goes with it.
	sig := imageManifest(pushBlob(t, a, "imgs/app", config, admin), len(config),
		map[string]int{pushBlob(t, a, "imgs/app", []byte("signature"), admin): 9},
		map[string]any{"subject": map[string]any{"mediaType": ociManifest, "digest": v1, "size": 1}})
	mustDo(t, 201, "PUT", a+"/v2/imgs/app/manifests/sha256:"+sum(sig), string(sig), with(admin, "Content-Type", ociManifest))
	if _, err := nodes[0].app.Pool.Exec(context.Background(), `UPDATE artifacts SET updated_at = now() - interval '1 day'
		WHERE path = 'app/_tags/v1'`); err != nil {
		t.Fatal(err)
	}

	var pv struct {
		Artifacts  int
		FreedBytes int64
		Candidates []struct{ Path, Rule, Reason string }
	}
	mustDo(t, 200, "GET", b+"/api/v1/repositories/imgs/cleanup/preview", "", admin).json(t, &pv)
	var paths []string
	for _, c := range pv.Candidates {
		paths = append(paths, c.Path)
	}
	want := []string{
		"app/_blobs/sha256:" + sum([]byte("signature")),
		"app/_blobs/sha256:" + sum(only1),
		"app/_manifests/" + v1,
		"app/_manifests/sha256:" + sum(sig),
		"app/_tags/v1",
	}
	slices.Sort(want) // candidates come in path order; digests vary with the manifests' layer order
	if strings.Join(paths, " ") != strings.Join(want, " ") {
		t.Fatalf("candidates:\n got %v\nwant %v", paths, want)
	}
	// Only the layer unique to v1 and the small signature parts count; the shared layer and config stay, and
	// only1 also stays referenced from base, so it frees nothing either.
	if pv.FreedBytes <= 0 || pv.FreedBytes >= int64(len(only1)) {
		t.Errorf("freed %d bytes", pv.FreedBytes)
	}

	mustDo(t, 202, "POST", a+"/api/v1/repositories/imgs/cleanup/run", "", admin)
	var runs struct{ Runs []struct{ State string } }
	waitFor(t, func() bool {
		mustDo(t, 200, "GET", b+"/api/v1/repositories/imgs/cleanup/runs", "", admin).json(t, &runs)
		return len(runs.Runs) == 1 && runs.Runs[0].State != "running"
	})
	if runs.Runs[0].State != "succeeded" {
		t.Fatalf("runs = %+v", runs)
	}
	mustDo(t, 404, "GET", b+"/v2/imgs/app/manifests/v1", "", admin)
	mustDo(t, 404, "GET", b+"/v2/imgs/app/manifests/"+v1, "", admin)
	mustDo(t, 404, "GET", b+"/v2/imgs/app/blobs/sha256:"+sum(only1), "", admin)
	mustDo(t, 200, "GET", b+"/v2/imgs/app/manifests/v2", "", admin)
	mustDo(t, 200, "GET", b+"/v2/imgs/app/blobs/sha256:"+sum(shared), "", admin)
	mustDo(t, 200, "GET", b+"/v2/imgs/base/blobs/sha256:"+sum(only1), "", admin)
	var refs struct{ Manifests []any }
	mustDo(t, 200, "GET", b+"/v2/imgs/app/referrers/"+v1, "", admin).json(t, &refs)
	if len(refs.Manifests) != 0 {
		t.Errorf("referrers of a deleted manifest = %+v", refs)
	}
}

// fakeTrivy writes a stand-in for the trivy command that checks it was given an OCI layout, counts its runs in
// count, and reports one high vulnerability for images with a layer containing VULNERABLE.
func fakeTrivy(t *testing.T) (path, count string) {
	t.Helper()
	dir := t.TempDir()
	path, count = filepath.Join(dir, "trivy"), filepath.Join(dir, "count")
	script := `#!/bin/sh
dir=""
for a in "$@"; do case "$a" in --download-db-only|--download-java-db-only) exit 0 ;; esac; done
while [ $# -gt 0 ]; do [ "$1" = "--input" ] && dir="$2"; shift; done
[ -f "$dir/index.json" ] && [ -f "$dir/oci-layout" ] || { echo "no OCI layout at $dir" >&2; exit 2; }
echo run >> ` + count + `
if grep -rq VULNERABLE "$dir/blobs"; then
  printf '{"Results":[{"Target":"img","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0001","PkgName":"libexample","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH","Title":"example flaw"}]}]}'
else
  printf '{"Results":[]}'
fi
`
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { // #nosec G306 -- test executable
		t.Fatal(err)
	}
	return path, count
}

func runs(t *testing.T, count string) int {
	t.Helper()
	b, err := os.ReadFile(count) // #nosec G304 -- test file
	if errors.Is(err, os.ErrNotExist) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "run")
}

// TestDockerImageScan covers the content scan of images before their manifests are first served (requirements
// §6): one scan per image across nodes, refusal as a registry error, exceptions by digest and report-only mode.
func TestDockerImageScan(t *testing.T) {
	trivy, count := fakeTrivy(t)
	nodes := clusterWith(t, 2, func(c *config.Config) { c.Vulnerabilities.Trivy.Path = trivy })
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"scanned","format":"docker","kind":"local","anonymousRead":true}`)
	config := []byte(`{"os":"linux"}`)
	push := func(tag string, layer []byte) string {
		cfg := pushBlob(t, a, "scanned/app", config, admin)
		l := pushBlob(t, a, "scanned/app", layer, admin)
		man := imageManifest(cfg, len(config), map[string]int{l: len(layer)}, nil)
		mustDo(t, 201, "PUT", a+"/v2/scanned/app/manifests/"+tag, string(man), with(admin, "Content-Type", ociManifest))
		return "sha256:" + sum(man)
	}
	push("ok", []byte("a clean layer"))
	bad := push("bad", []byte("a VULNERABLE layer"))
	if n := runs(t, count); n != 0 {
		t.Fatalf("scanned %d times on push; scans happen on first pull", n)
	}

	// The first pull scans; later pulls, on any node and by digest or tag, use the stored scan.
	mustDo(t, 200, "GET", b+"/v2/scanned/app/manifests/ok", "", nil)
	mustDo(t, 200, "GET", a+"/v2/scanned/app/manifests/ok", "", nil)
	mustDo(t, 200, "HEAD", a+"/v2/scanned/app/manifests/ok", "", nil)
	if n := runs(t, count); n != 1 {
		t.Errorf("clean image scanned %d times", n)
	}
	r := do(t, "GET", b+"/v2/scanned/app/manifests/bad", nil, nil)
	if r.code != 403 || r.hdr.Get("X-Stashyard-Blocked") != "vulnerability-policy" ||
		!strings.Contains(string(r.body), `"code":"DENIED"`) || !strings.Contains(string(r.body), "scanned/app:bad is blocked") || !strings.Contains(string(r.body), "CVE-2026-0001 (high, fixed in libexample 1.1)") {
		t.Fatalf("vulnerable pull = %d %s", r.code, r.body)
	}
	mustDo(t, 403, "GET", a+"/v2/scanned/app/manifests/"+bad, "", nil)
	// HEAD has no body to carry the message: it answers, marked blocked, and the client's GET is refused.
	if r := do(t, "HEAD", a+"/v2/scanned/app/manifests/bad", nil, nil); r.code != 200 ||
		r.hdr.Get("X-Stashyard-Blocked") != "vulnerability-policy" || r.hdr.Get("Docker-Content-Digest") != bad {
		t.Fatalf("HEAD of a blocked manifest = %d %v", r.code, r.hdr)
	}
	if n := runs(t, count); n != 2 {
		t.Errorf("scanned %d times", n)
	}
	// OCI artifacts that are not images, such as Helm charts, are not scanned.
	chartCfg := pushBlob(t, a, "scanned/charts/web", []byte(`{"name":"web"}`), admin)
	chart := pushBlob(t, a, "scanned/charts/web", []byte("a VULNERABLE chart"), admin)
	helm := imageManifest(chartCfg, 14, map[string]int{chart: 18}, map[string]any{
		"config": map[string]any{"mediaType": "application/vnd.cncf.helm.config.v1+json", "digest": chartCfg, "size": 14}})
	mustDo(t, 201, "PUT", a+"/v2/scanned/charts/web/manifests/0.1.0", string(helm), with(admin, "Content-Type", ociManifest))
	mustDo(t, 200, "GET", b+"/v2/scanned/charts/web/manifests/0.1.0", "", nil)
	if n := runs(t, count); n != 2 {
		t.Errorf("a chart ran the scanner (%d runs)", n)
	}
	// The check endpoint and report show the stored scan.
	var dec struct {
		Failed   bool
		Findings []struct{ ID string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/repositories/scanned/vulnerabilities/check?path=app/_tags/bad", "", nil).json(t, &dec)
	if !dec.Failed || len(dec.Findings) != 1 || dec.Findings[0].ID != "CVE-2026-0001" {
		t.Errorf("check = %+v", dec)
	}

	// An exception for the image digest lets it through.
	exp := time.Now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)
	mustDo(t, 201, "POST", a+"/api/v1/vulnerabilities/exceptions", `{"repository":"scanned","digest":"`+bad+`",
		"advisories":["CVE-2026-0001"],"reason":"not reachable","expiresAt":"`+exp+`"}`, admin)
	eventually(t, 200, "GET", b+"/v2/scanned/app/manifests/bad")

	// A failing scanner fails closed for images never scanned.
	if err := os.WriteFile(trivy, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil { // #nosec G306 -- test executable
		t.Fatal(err)
	}
	push("new", []byte("another layer"))
	if r := do(t, "GET", a+"/v2/scanned/app/manifests/new", nil, nil); r.code != 503 || !strings.Contains(string(r.body), "UNAVAILABLE") {
		t.Errorf("scan failure = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", a+"/v2/scanned/app/manifests/ok", "", nil) // already scanned
}

func TestDockerPathPermissions(t *testing.T) {
	u := cluster(t, 1)[0].url
	createRepo(t, u, `{"name":"perm","format":"docker","kind":"local"}`)
	config := []byte(`{"os":"linux"}`)
	cfg := pushBlob(t, u, "perm/app", config, admin)
	layer := []byte("layer")
	l := pushBlob(t, u, "perm/app", layer, admin)
	man := imageManifest(cfg, len(config), map[string]int{l: len(layer)}, nil)

	// dev may only move dev-* tags: permissions apply to the tag or digest a request names.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"dev","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"dev-tags","repositories":["perm"],
		"paths":["app/_tags/dev-*"],"grants":[{"user":"dev","actions":["read","deploy"]}]}`, admin)
	dev := bearerOf(newKey(t, u, "dev"))
	ct := with(dev, "Content-Type", ociManifest)
	if r := do(t, "PUT", u+"/v2/perm/app/manifests/dev-1", bytes.NewReader(man), ct); r.code != 201 {
		t.Fatalf("push dev-1 = %d %s", r.code, r.body)
	}
	if r := do(t, "PUT", u+"/v2/perm/app/manifests/prod", bytes.NewReader(man), ct); r.code != 403 {
		t.Errorf("push prod = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", u+"/v2/perm/app/manifests/dev-1", "", dev)
	mustDo(t, 403, "GET", u+"/v2/perm/app/manifests/"+"sha256:"+sum(man), "", dev)
	mustDo(t, 403, "GET", u+"/v2/perm/app/blobs/"+l, "", dev)
	if r := do(t, "POST", u+"/v2/perm/app/blobs/uploads/?digest="+l, bytes.NewReader(layer), dev); r.code != 403 {
		t.Errorf("blob push = %d %s", r.code, r.body)
	}

	// Deleting the manifest by digest would also delete prod, which dev may not delete.
	mustDo(t, 201, "PUT", u+"/v2/perm/app/manifests/prod", string(man), with(admin, "Content-Type", ociManifest))
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"dev-delete","repositories":["perm"],
		"paths":["app/_manifests/**","app/_tags/dev-*"],"grants":[{"user":"dev","actions":["delete"]}]}`, admin)
	mustDo(t, 403, "DELETE", u+"/v2/perm/app/manifests/sha256:"+sum(man), "", dev)
	mustDo(t, 200, "GET", u+"/v2/perm/app/manifests/prod", "", admin)
	mustDo(t, 200, "GET", u+"/v2/perm/app/manifests/dev-1", "", admin)
	mustDo(t, 202, "DELETE", u+"/v2/perm/app/manifests/sha256:"+sum(man), "", admin)
}

func TestDockerPushThroughVirtual(t *testing.T) {
	// An upstream holding a base layer, as Docker Hub holds the layers of base images.
	upLayer := []byte("upstream base layer")
	ul := "sha256:" + sum(upLayer)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/":
		case "/v2/app/blobs/" + ul:
			w.Header().Set("Docker-Content-Digest", ul)
			_, _ = w.Write(upLayer)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	u := cluster(t, 1)[0].url
	createRepo(t, u, `{"name":"base","format":"docker","kind":"local"}`)
	createRepo(t, u, `{"name":"apps","format":"docker","kind":"local"}`)
	createRepo(t, u, `{"name":"up","format":"docker","kind":"remote","remote":{"url":"`+upstream.URL+`"}}`)
	createRepo(t, u, `{"name":"all","format":"docker","kind":"virtual","virtual":{"members":["apps","base","up"],"defaultDeploy":"apps"}}`)
	config := []byte(`{"os":"linux"}`)
	cfg := pushBlob(t, u, "all/app", config, admin) // lands in apps
	shared := []byte("base layer")
	l := pushBlob(t, u, "base/app", shared, admin)
	// The client sees the base layers through the virtual repository (one local, one upstream), so does not upload
	// them.
	mustDo(t, 200, "HEAD", u+"/v2/all/app/blobs/"+l, "", admin)
	man := imageManifest(cfg, len(config), map[string]int{l: len(shared), ul: len(upLayer)}, nil)
	if r := do(t, "PUT", u+"/v2/all/app/manifests/v1", bytes.NewReader(man), with(admin, "Content-Type", ociManifest)); r.code != 201 {
		t.Fatalf("push through virtual = %d %s", r.code, r.body)
	}
	if r := mustDo(t, 200, "GET", u+"/v2/apps/app/blobs/"+l, "", admin); !bytes.Equal(r.body, shared) {
		t.Error("the layer was not linked into the deploy target")
	}
	if r := mustDo(t, 200, "GET", u+"/v2/apps/app/blobs/"+ul, "", admin); !bytes.Equal(r.body, upLayer) {
		t.Error("the upstream layer was not linked into the deploy target")
	}
	mustDo(t, 200, "GET", u+"/v2/apps/app/manifests/v1", "", admin)
	missing := imageManifest(cfg, len(config), map[string]int{"sha256:" + sum([]byte("nowhere")): 7}, nil)
	mustDo(t, 400, "PUT", u+"/v2/all/app/manifests/v2", string(missing), with(admin, "Content-Type", ociManifest))
}
