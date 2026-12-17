// SPDX-License-Identifier: Apache-2.0

package unpack_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"strconv"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/unpack"
)

func TestReader(t *testing.T) {
	b, err := io.ReadAll(unpack.NewReader(strings.NewReader("12345"), 5))
	if err != nil || string(b) != "12345" {
		t.Errorf("at the cap: %q %v", b, err)
	}
	r := unpack.NewReader(strings.NewReader("123456"), 5)
	if _, err := io.ReadAll(r); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("past the cap: %v", err)
	}
	if r.Remaining() != 0 {
		t.Errorf("remaining past the cap = %d", r.Remaining())
	}
	r = unpack.NewReader(strings.NewReader("123"), 5)
	_, _ = io.ReadAll(r)
	if r.Remaining() != 2 {
		t.Errorf("remaining = %d", r.Remaining())
	}
}

func makeTar(t *testing.T, entries int, size int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: "f" + strconv.Itoa(i), Mode: 0o644, Size: size}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// readTar reads every entry of a tar, skipping the data, as an archive check does.
func readTar(tr *unpack.Tar) error {
	for {
		_, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func TestTar(t *testing.T) {
	b := makeTar(t, 10, 100)
	if err := readTar(unpack.NewTar(bytes.NewReader(b), int64(len(b)), 10)); err != nil {
		t.Errorf("within the caps: %v", err)
	}
	if err := readTar(unpack.NewTar(bytes.NewReader(b), int64(len(b)), 9)); !errors.Is(err, unpack.ErrTooLarge) ||
		!strings.Contains(err.Error(), "more than 9 entries") {
		t.Errorf("too many entries: %v", err)
	}
	// Skipped data counts: one entry of 1 MiB is refused under a smaller cap, though its data is never read.
	big := makeTar(t, 1, 1<<20)
	if err := readTar(unpack.NewTar(bytes.NewReader(big), 1<<19, 10)); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("skipped data past the cap: %v", err)
	}
}

func makeZip(t *testing.T, entries int) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := range entries {
		if _, err := zw.CreateHeader(&zip.FileHeader{Name: strconv.Itoa(i), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestOpenZip(t *testing.T) {
	b := makeZip(t, 11)
	zr, err := unpack.OpenZip(bytes.NewReader(b), int64(len(b)), 11)
	if err != nil || len(zr.File) != 11 {
		t.Fatalf("within the cap: %v", err)
	}
	if _, err := unpack.OpenZip(bytes.NewReader(b), int64(len(b)), 10); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("too many entries: %v", err)
	}
	// With a prefix before the archive (a self-extracting stub), the directory is still found and counted.
	p := append([]byte("#!/bin/sh\nexit 0\n"), b...)
	if err := unpack.ZipEntries(bytes.NewReader(p), int64(len(p)), 10); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("prefixed zip: %v", err)
	}
	if _, err := unpack.OpenZip(strings.NewReader("not a zip"), 9, 10); err == nil || errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("not a zip: %v", err)
	}
}
