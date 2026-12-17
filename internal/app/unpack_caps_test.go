// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strconv"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/config"
)

// zeroTarGz builds a .tar.gz whose first entry, name, holds size zero bytes, compressed to a small fraction of that:
// gzip members of zeros, which a reader takes as one stream. The archive is cut off after the entry's data: the
// server must refuse it while unpacking, before it reaches the end.
func zeroTarGz(t *testing.T, name string, size int64) []byte {
	t.Helper()
	const chunk = 64 << 20
	var hdr bytes.Buffer
	if err := tar.NewWriter(&hdr).WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: size, Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := gzip.NewWriter(&out)
	_, _ = zw.Write(hdr.Bytes())
	_ = zw.Close()
	var zeros bytes.Buffer
	zw = gzip.NewWriter(&zeros)
	_, _ = zw.Write(make([]byte, chunk))
	_ = zw.Close()
	for n := int64(0); n < size; n += chunk {
		out.Write(zeros.Bytes())
	}
	return out.Bytes()
}

// manyTarGz builds a .tar.gz of n empty entries under dir.
func manyTarGz(t *testing.T, dir string, n int) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for i := range n {
		if err := tw.WriteHeader(&tar.Header{Name: dir + strconv.Itoa(i), Mode: 0o644, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

// TestUploadUnpackCaps checks that uploads of archives that unpack to more than a format allows, or hold too many
// entries, are refused with 413 and leave nothing stored: a Cargo crate (512 MiB, 50,000 entries) and a CocoaPods
// archive (formats.cocoapods.maxUnpackedSize, set to 64 MiB here).
func TestUploadUnpackCaps(t *testing.T) {
	a := clusterWith(t, 1, func(c *config.Config) { c.Formats.CocoaPods.MaxUnpackedSize = 64 << 20 })[0].url
	createRepo(t, a, `{"name":"caps-crates","format":"cargo","kind":"local"}`)
	createRepo(t, a, `{"name":"caps-pods","format":"cocoapods","kind":"local"}`)
	key := map[string]string{"Authorization": strings.TrimPrefix(admin["Authorization"], "Bearer ")}
	pub := a + "/cargo/caps-crates/api/v1/crates/new"
	meta := `{"name":"bomb","vers":"1.0.0","deps":[],"features":{}}`

	bomb := zeroTarGz(t, "bomb-1.0.0/zeros", 512<<20+1)
	if len(bomb) > 2<<20 {
		t.Fatalf("the crate is %d bytes compressed", len(bomb))
	}
	r := mustDo(t, 413, "PUT", pub, cargoPublish(meta, bomb), key)
	if !strings.Contains(string(r.body), "too large unpacked") {
		t.Errorf("crate refused with %s", r.body)
	}
	mustDo(t, 413, "PUT", pub, cargoPublish(meta, manyTarGz(t, "bomb-1.0.0/", 50_001)), key)
	// Within the caps, the same crate is published.
	mustDo(t, 200, "PUT", pub, cargoPublish(strings.Replace(meta, "1.0.0", "1.0.1", 1), makeCrate(t, "bomb", "1.0.1", "")), key)

	put := a + "/cocoapods/caps-pods/pods/Bomb/1.0.0/Bomb-1.0.0.tar.gz"
	mustDo(t, 413, "PUT", put, string(zeroTarGz(t, "pod/zeros", 64<<20+1)), admin)
	mustDo(t, 400, "PUT", put, string(podTarGz(t, map[string]string{"x": "y"})), admin) // still a 400 when no podspec

	for repo, want := range map[string]int{"caps-crates": 1, "caps-pods": 0} {
		var page struct{ Artifacts []struct{ Path string } }
		mustDo(t, 200, "GET", a+"/api/v1/repositories/"+repo+"/artifacts", "", admin).json(t, &page)
		if len(page.Artifacts) != want || (want == 1 && !strings.Contains(page.Artifacts[0].Path, "1.0.1")) {
			t.Errorf("%s holds %+v", repo, page.Artifacts)
		}
	}
}
