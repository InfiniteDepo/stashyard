// SPDX-License-Identifier: Apache-2.0

package hex

import (
	"bytes"
	"os"
	"testing"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

func FuzzReadTarball(f *testing.F) {
	b, err := os.ReadFile("testdata/greeter-0.3.0.tar")
	if err != nil {
		f.Fatal(err)
	}
	if _, err := readTarball(bytes.NewReader(b)); err != nil {
		f.Fatalf("the seed tarball does not read: %v", err)
	}
	f.Add(b)
	f.Add(buildTarball(f, `{<<"name">>,<<"web">>}.{<<"version">>,<<"1.0.0">>}.`, "x"))
	f.Fuzz(func(t *testing.T, b []byte) {
		info, err := readTarball(bytes.NewReader(b))
		if err == nil && (!nameRE.MatchString(info.Name) || !versionRE.MatchString(info.Version) || len(info.Inner) != 32) {
			t.Errorf("readTarball accepted %+v", info)
		}
	})
}

func FuzzReadTerms(f *testing.F) {
	b, err := os.ReadFile("testdata/mix-metadata.config")
	if err != nil {
		f.Fatal(err)
	}
	if _, err := parseMetadata(string(b)); err != nil {
		f.Fatalf("the seed metadata does not read: %v", err)
	}
	f.Add(string(b))
	f.Add(`{<<"requirements">>,#{<<"plug">> => #{<<"requirement">> => <<"~> 1.0">>}}}. {'a',"\x{1F600}\101"}.`)
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = readTerms(s)
		_, _ = parseMetadata(s)
	})
}

func FuzzDecodeRegistry(f *testing.F) {
	f.Add((&Package{Name: "web", Repository: "corp", Releases: []Release{{Version: "1.0.0", InnerChecksum: []byte{1},
		Dependencies: []Dependency{{Package: "plug", Requirement: ">= 0.0.0"}}, Retired: &Retirement{Reason: 1}}}}).Encode())
	f.Add((&Versions{Repository: "corp", Packages: []VersionedPackage{{Name: "web", Versions: []string{"1.0.0"}, Retired: []int32{0}}}}).Encode())
	f.Add((&Names{Repository: "corp", Packages: []NamedPackage{{Name: "web", Updated: 1}}}).Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = DecodePackage(b)
		_, _ = DecodeVersions(b)
		_, _ = DecodeNames(b)
		_, _ = DecodeSigned(b)
		_, _ = openResource(b, nil)
	})
}

func FuzzDecodeETF(f *testing.F) {
	b, _ := encodeETF(map[string]any{"reason": "security", "message": "x", "n": []any{1, int64(1) << 40}})
	f.Add(b)
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = decodeETF(b)
	})
}
