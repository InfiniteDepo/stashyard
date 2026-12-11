// SPDX-License-Identifier: Apache-2.0

// Package rpmtest builds small RPM packages for tests: a lead, a signature header with the header's SHA-256, a
// header, and a payload with its digest.
package rpmtest

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"sort"
)

// Tag is a header entry: a string, string array, int32 array or uint16 array value.
type Tag struct {
	Tag int32
	Val any
}

// Header tags used by Package.
const (
	TagSigSHA256     = 273
	TagName          = 1000
	TagVersion       = 1001
	TagRelease       = 1002
	TagSummary       = 1004
	TagDescription   = 1005
	TagBuildTime     = 1006
	TagSize          = 1009
	TagLicense       = 1014
	TagURL           = 1020
	TagArch          = 1022
	TagFileModes     = 1030
	TagFileFlags     = 1037
	TagSourceRPM     = 1044
	TagProvideName   = 1047
	TagRequireFlags  = 1048
	TagRequireName   = 1049
	TagRequireVer    = 1050
	TagChangelogTime = 1080
	TagChangelogName = 1081
	TagChangelogText = 1082
	TagProvideFlags  = 1112
	TagProvideVer    = 1113
	TagDirIndexes    = 1116
	TagBaseNames     = 1117
	TagDirNames      = 1118
	TagPayloadDigest = 5092
	TagPayloadAlgo   = 5093
)

// Header encodes a header structure.
func Header(tags []Tag) []byte {
	tags = append([]Tag(nil), tags...)
	sort.SliceStable(tags, func(i, j int) bool { return tags[i].Tag < tags[j].Tag })
	var index, data bytes.Buffer
	entry := func(tag, typ int32, off, count int) {
		_ = binary.Write(&index, binary.BigEndian, []int32{tag, typ, int32(off), int32(count)}) // #nosec G115 -- small test packages
	}
	for _, t := range tags {
		switch v := t.Val.(type) {
		case string:
			off := data.Len()
			data.WriteString(v)
			data.WriteByte(0)
			entry(t.Tag, 6, off, 1)
		case []string:
			off := data.Len()
			for _, s := range v {
				data.WriteString(s)
				data.WriteByte(0)
			}
			entry(t.Tag, 8, off, len(v))
		case []int32:
			for data.Len()%4 != 0 {
				data.WriteByte(0)
			}
			off := data.Len()
			_ = binary.Write(&data, binary.BigEndian, v)
			entry(t.Tag, 4, off, len(v))
		case []uint16:
			for data.Len()%2 != 0 {
				data.WriteByte(0)
			}
			off := data.Len()
			_ = binary.Write(&data, binary.BigEndian, v)
			entry(t.Tag, 3, off, len(v))
		}
	}
	var out bytes.Buffer
	out.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
	_ = binary.Write(&out, binary.BigEndian, []uint32{uint32(index.Len() / 16), uint32(data.Len())}) // #nosec G115 -- small test packages
	out.Write(index.Bytes())
	out.Write(data.Bytes())
	return out.Bytes()
}

// Build builds a binary RPM package from header tags and a payload.
func Build(tags []Tag, payload []byte) []byte {
	pd := sha256.Sum256(payload)
	tags = append(append([]Tag(nil), tags...), Tag{TagPayloadDigest, []string{hex.EncodeToString(pd[:])}}, Tag{TagPayloadAlgo, []int32{8}})
	hdr := Header(tags)
	hs := sha256.Sum256(hdr)
	sig := Header([]Tag{{TagSigSHA256, hex.EncodeToString(hs[:])}})
	var out bytes.Buffer
	lead := make([]byte, 96)
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0})
	out.Write(lead)
	out.Write(sig)
	for out.Len()%8 != 0 {
		out.WriteByte(0)
	}
	out.Write(hdr)
	out.Write(payload)
	return out.Bytes()
}

// Tags are the header of a small package installing /usr/bin/<name>, with extra provides.
func Tags(name, version, release, arch string, provides ...string) []Tag {
	pn, pf, pv := []string{name}, []int32{8}, []string{version + "-" + release}
	for _, p := range provides {
		pn, pf, pv = append(pn, p), append(pf, 0), append(pv, "")
	}
	return []Tag{
		{TagName, name}, {TagVersion, version}, {TagRelease, release}, {TagArch, arch},
		{TagSummary, "the " + name + " package"}, {TagDescription, "Says hello & more <tags>."}, {TagLicense, "MIT"},
		{TagSourceRPM, name + "-" + version + "-" + release + ".src.rpm"}, {TagBuildTime, []int32{1700000000}},
		{TagSize, []int32{1234}}, {TagURL, "https://example.org"},
		{TagProvideName, pn}, {TagProvideFlags, pf}, {TagProvideVer, pv},
		{TagRequireName, []string{"/bin/sh", "rpmlib(CompressedFileNames)", "glibc"}},
		{TagRequireFlags, []int32{1 << 6, 2 | 8, 4 | 8}},
		{TagRequireVer, []string{"", "3.0.4-1", "2:2.34"}},
		{TagBaseNames, []string{name, "doc", "README"}},
		{TagDirNames, []string{"/usr/bin/", "/usr/share/", "/usr/share/doc/"}},
		{TagDirIndexes, []int32{0, 1, 2}},
		{TagFileModes, []uint16{0o100755, 0o40755, 0o100644}},
		{TagFileFlags, []int32{0, 0, 0}},
		{TagChangelogTime, []int32{1700000000}}, {TagChangelogName, []string{"Owner <owner@example.com> - " + version}},
		{TagChangelogText, []string{"- first release"}},
	}
}

// Package builds a small package (Tags) with a payload.
func Package(name, version, release, arch string, payload string, provides ...string) []byte {
	return Build(Tags(name, version, release, arch, provides...), []byte(payload))
}
