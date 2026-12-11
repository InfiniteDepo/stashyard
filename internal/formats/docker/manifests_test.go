// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestWithoutForeignLayers(t *testing.T) {
	d := func(s string) string { return "sha256:" + strings.Repeat(s, 64) }
	raw := []byte(`{"schemaVersion":2,"mediaType":"` + mediaDockerManifest + `",
		"config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"` + d("c") + `","size":1},
		"layers":[{"mediaType":"application/vnd.docker.image.rootfs.foreign.diff.tar.gzip","digest":"` + d("f") + `",
		"size":1,"urls":["https://registry.example.org/base"]},
		{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","digest":"` + d("a") + `","size":1}]}`)
	man, meta, err := parseManifest(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(meta.Blobs) != 2 {
		t.Fatalf("blobs %v: foreign layers are not blobs here", meta.Blobs)
	}
	config := []byte(`{"os":"windows","rootfs":{"type":"layers","diff_ids":["` + d("1") + `","` + d("2") + `"]}}`)
	out, cfg, err := withoutForeignLayers(raw, man, config)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := parseManifest(out, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Layers) != 1 || got.Layers[0].Digest != d("a") || got.Config.Digest != digestOf(cfg) || got.Config.Size != int64(len(cfg)) {
		t.Errorf("layers %+v config %+v", got.Layers, got.Config)
	}
	var c struct {
		OS     string
		RootFS struct {
			DiffIDs []string `json:"diff_ids"`
		}
	}
	if err := json.Unmarshal(cfg, &c); err != nil || c.OS != "windows" || len(c.RootFS.DiffIDs) != 1 || c.RootFS.DiffIDs[0] != d("2") {
		t.Errorf("config %s", cfg)
	}
	if hasForeignLayers(got) {
		t.Error("foreign layers left")
	}
	if _, _, err := withoutForeignLayers(raw, man, []byte(`{"rootfs":{"diff_ids":[]}}`)); err == nil {
		t.Error("a config that disagrees with the manifest was accepted")
	}
	if _, _, err := parseManifest([]byte(`{"schemaVersion":1}`), "application/vnd.docker.distribution.manifest.v1+prettyjws"); err == nil {
		t.Error("schema 1 manifest accepted")
	}
}

func TestTokenRealm(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://stashyard-1:8080/v2/", nil)
	for public, want := range map[string]string{
		"https://registry.example.org":            "https://registry.example.org/v2/token",
		"https://registry.example.org/stashyard/": "https://registry.example.org/stashyard/v2/token",
		"": "http://stashyard-1:8080/v2/token",
	} {
		h := &handler{svc: &format.Services{PublicURL: public}}
		if got := h.realm(r); got != want {
			t.Errorf("public URL %q: realm %s, want %s", public, got, want)
		}
	}
}

func TestWarnAuthIsRateLimited(t *testing.T) {
	var buf bytes.Buffer
	h := &handler{svc: &format.Services{Log: slog.New(slog.NewTextHandler(&buf, nil))}}
	virt, hub := &repo.Repository{Name: "images"}, &repo.Repository{Name: "hub"}
	for range 3 {
		h.warnAuth(virt, hub, remote.ErrAuth)
	}
	h.warnAuth(virt, &repo.Repository{Name: "ghcr"}, remote.ErrAuth)
	if n := strings.Count(buf.String(), "rejected its credentials"); n != 2 {
		t.Errorf("%d warnings, want one per member:\n%s", n, buf.String())
	}
}
