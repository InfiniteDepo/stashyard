// SPDX-License-Identifier: Apache-2.0

package apk

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func FuzzReadPackage(f *testing.F) {
	f.Add([]byte{0x1f, 0x8b, 8, 0})
	for _, sign := range []bool{false, true} {
		pkg, _ := buildPackage(f, pkginfo, sign)
		if _, err := readPackage(bytes.NewReader(pkg)); err != nil {
			f.Fatalf("the seed package does not read: %v", err)
		}
		f.Add(pkg)
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readPackage(bytes.NewReader(b)) })
}

func FuzzParsePKGINFO(f *testing.F) {
	f.Add([]byte("pkgname = hello\npkgver = 1.0-r0\narch = x86_64\ndepend = so:libc.musl-x86_64.so.1\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parsePKGINFO(bytes.NewReader(b)) })
}

const fuzzIndex = "C:Q1abc=\nP:hello\nV:1.0-r0\nA:x86_64\nS:42\nI:84\nD:so:libc.musl-x86_64.so.1\n\nC:Q1def=\nP:world\nV:2.0-r1\np:cmd:world\n\n"

func FuzzReadIndex(f *testing.F) {
	f.Add([]byte(fuzzIndex))
	f.Add([]byte("P:x\n\n\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = readIndex(bytes.NewReader(b), func(entry) error { return nil })
	})
}

func FuzzReadSignedIndex(f *testing.F) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	signed, err := signIndex(k, "test.rsa.pub", "desc", []byte(fuzzIndex))
	if err != nil {
		f.Fatal(err)
	}
	if _, err := readSignedIndex(signed, 1<<20); err != nil {
		f.Fatalf("the seed index does not read: %v", err)
	}
	f.Add(signed)
	var unsigned bytes.Buffer
	if err := tarGz(&unsigned, true, map[string][]byte{"APKINDEX": []byte(fuzzIndex)}, "APKINDEX"); err != nil {
		f.Fatal(err)
	}
	f.Add(unsigned.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readSignedIndex(b, 1<<20) })
}
