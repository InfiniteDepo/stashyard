// SPDX-License-Identifier: Apache-2.0

package cocoapods

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"strconv"
	"testing"

	"github.com/infinitedepo/stashyard/internal/unpack"
)

type podEntry struct {
	name string
	size int64
	body string
}

// podTarGz builds a .tar.gz of entries, each of its body or else of size zero bytes.
func podTarGz(t *testing.T, entries ...podEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		data := []byte(e.body)
		if e.body == "" {
			data = make([]byte, e.size)
		}
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestArchivePodspecCaps(t *testing.T) {
	defer func(n int64, e int) { maxPodUnpacked, maxPodEntries = n, e }(maxPodUnpacked, maxPodEntries)
	maxPodUnpacked, maxPodEntries = 1<<20, 10
	spec := podEntry{name: "Pod/Pod.podspec.json", body: `{"name":"Pod","version":"1.0"}`}
	if _, err := readArchivePodspec(bytes.NewReader(podTarGz(t, spec)), "Pod", "Pod.tar.gz"); err != nil {
		t.Errorf("a small archive: %v", err)
	}
	// A small, highly compressed entry before the podspec, unpacking past the cap.
	bomb := podTarGz(t, podEntry{name: "Pod/zeros", size: 2 << 20}, spec)
	if len(bomb) > 64<<10 {
		t.Fatalf("the test archive is %d bytes compressed", len(bomb))
	}
	if _, err := readArchivePodspec(bytes.NewReader(bomb), "Pod", "Pod.tar.gz"); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("past the unpacked cap: %v", err)
	}
	var many []podEntry
	for i := range 10 {
		many = append(many, podEntry{name: "Pod/" + strconv.Itoa(i), body: "x"})
	}
	if _, err := readArchivePodspec(bytes.NewReader(podTarGz(t, append(many, spec)...)), "Pod", "Pod.tar.gz"); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("past the entry cap: %v", err)
	}
	if _, err := readArchivePodspec(bytes.NewReader(podTarGz(t, append(many[1:], spec)...)), "Pod", "Pod.tar.gz"); err != nil {
		t.Errorf("at the entry cap: %v", err)
	}

	// A zip's entries are counted before its central directory is loaded.
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	for i := range 11 {
		if _, err := zw.Create("Pod/" + strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := readArchivePodspec(bytes.NewReader(zb.Bytes()), "Pod", "Pod.zip"); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("a zip past the entry cap: %v", err)
	}
}
