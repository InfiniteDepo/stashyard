// SPDX-License-Identifier: Apache-2.0

package hex

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
)

// The Hex registry resources are Protocol Buffers messages (hex_core's proto files). Only what the server reads and
// writes is decoded and encoded here, by hand: unknown fields are skipped on decode, as protobuf requires.

// Signed is the envelope of every registry resource: the encoded message and its RSA signature (SHA-512, PKCS #1
// v1.5) over it.
type Signed struct {
	Payload   []byte
	Signature []byte
}

// Names is /names: every package of the repository.
type Names struct {
	Packages   []NamedPackage
	Repository string
}

// NamedPackage is a package in Names.
type NamedPackage struct {
	Name string
	// Updated is when the package last changed, in seconds since the epoch (0: not given).
	Updated int64
}

// Versions is /versions: every package with its versions.
type Versions struct {
	Packages   []VersionedPackage
	Repository string
}

// VersionedPackage is a package in Versions; Retired holds the indexes in Versions of retired versions.
type VersionedPackage struct {
	Name     string
	Versions []string
	Retired  []int32
}

// Package is /packages/<name>: a package's releases.
type Package struct {
	Releases   []Release
	Name       string
	Repository string
}

// Release is one version of a package.
type Release struct {
	Version       string
	InnerChecksum []byte
	Dependencies  []Dependency
	Retired       *Retirement
	OuterChecksum []byte
	// Published is when the release was published, in seconds since the epoch (0: not given).
	Published int64
}

// Dependency is a release's requirement.
type Dependency struct {
	Package     string `json:"package"`
	Requirement string `json:"requirement"`
	Optional    bool   `json:"optional,omitempty"`
	App         string `json:"app,omitempty"`
	Repository  string `json:"repository,omitempty"`
}

// Retirement is why a release is retired.
type Retirement struct {
	Reason  int32  `json:"reason"`
	Message string `json:"message,omitempty"`
}

// Retirement reasons, as the registry numbers them.
var retireReasons = map[string]int32{"other": 0, "invalid": 1, "security": 2, "deprecated": 3, "renamed": 4}

// --- encoding

type enc []byte

func (e *enc) tag(field, wire int) { *e = binary.AppendUvarint(*e, uint64(field)<<3|uint64(wire)) } //nolint:gosec // G115: small constants

func (e *enc) bytes(field int, b []byte) {
	e.tag(field, 2)
	*e = binary.AppendUvarint(*e, uint64(len(b)))
	*e = append(*e, b...)
}

func (e *enc) str(field int, s string) { e.bytes(field, []byte(s)) }

// optStr writes s unless it is empty.
func (e *enc) optStr(field int, s string) {
	if s != "" {
		e.str(field, s)
	}
}

func (e *enc) varint(field int, v uint64) {
	e.tag(field, 0)
	*e = binary.AppendUvarint(*e, v)
}

func timestamp(seconds int64) []byte {
	var t enc
	t.varint(1, uint64(seconds)) //nolint:gosec // G115: int64 encodes as its two's complement, as protobuf does
	t.varint(2, 0)
	return t
}

// Encode returns the message's bytes.
func (s *Signed) Encode() []byte {
	var e enc
	e.bytes(1, s.Payload)
	if s.Signature != nil {
		e.bytes(2, s.Signature)
	}
	return e
}

// Encode returns the message's bytes.
func (n *Names) Encode() []byte {
	var e enc
	for _, p := range n.Packages {
		var m enc
		m.str(1, p.Name)
		if p.Updated > 0 {
			m.bytes(3, timestamp(p.Updated))
		}
		e.bytes(1, m)
	}
	e.str(2, n.Repository)
	return e
}

// Encode returns the message's bytes.
func (v *Versions) Encode() []byte {
	var e enc
	for _, p := range v.Packages {
		var m enc
		m.str(1, p.Name)
		for _, s := range p.Versions {
			m.str(2, s)
		}
		if len(p.Retired) > 0 {
			var packed []byte
			for _, i := range p.Retired {
				packed = binary.AppendUvarint(packed, uint64(i)) //nolint:gosec // G115: indexes are not negative
			}
			m.bytes(3, packed)
		}
		e.bytes(1, m)
	}
	e.str(2, v.Repository)
	return e
}

// Encode returns the message's bytes.
func (p *Package) Encode() []byte {
	var e enc
	for _, r := range p.Releases {
		var m enc
		m.str(1, r.Version)
		m.bytes(2, r.InnerChecksum)
		for _, d := range r.Dependencies {
			var dm enc
			dm.str(1, d.Package)
			dm.str(2, d.Requirement)
			if d.Optional {
				dm.varint(3, 1)
			}
			dm.optStr(4, d.App)
			dm.optStr(5, d.Repository)
			m.bytes(3, dm)
		}
		if r.Retired != nil {
			var rm enc
			rm.varint(1, uint64(r.Retired.Reason)) //nolint:gosec // G115: reasons are small and not negative
			rm.optStr(2, r.Retired.Message)
			m.bytes(4, rm)
		}
		if len(r.OuterChecksum) > 0 {
			m.bytes(5, r.OuterChecksum)
		}
		if r.Published > 0 {
			m.bytes(7, timestamp(r.Published))
		}
		e.bytes(1, m)
	}
	e.str(2, p.Name)
	e.str(3, p.Repository)
	return e
}

// --- decoding

var errProto = errors.New("not a valid Hex registry message")

// field is one field read from a message.
type field struct {
	num  int
	wire int
	v    uint64 // varint
	b    []byte // length-delimited
}

// fields reads a message's fields, calling fn for each; groups are refused, other wire types skipped.
func fields(b []byte, fn func(f field) error) error {
	for len(b) > 0 {
		key, n := binary.Uvarint(b)
		if n <= 0 || key>>3 == 0 || key>>3 > math.MaxInt32 {
			return errProto
		}
		b = b[n:]
		f := field{num: int(key >> 3), wire: int(key & 7)}
		switch f.wire {
		case 0:
			if f.v, n = binary.Uvarint(b); n <= 0 {
				return errProto
			}
			b = b[n:]
		case 1:
			if len(b) < 8 {
				return errProto
			}
			b = b[8:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || l > uint64(len(b)-n) { //nolint:gosec // G115: n <= len(b)
				return errProto
			}
			f.b, b = b[n:n+int(l)], b[n+int(l):] //nolint:gosec // G115: l is at most len(b) (above)
		case 5:
			if len(b) < 4 {
				return errProto
			}
			b = b[4:]
		default:
			return errProto
		}
		if err := fn(f); err != nil {
			return err
		}
	}
	return nil
}

func (f field) bytesOf() ([]byte, error) {
	if f.wire != 2 {
		return nil, fmt.Errorf("%w: field %d is not length-delimited", errProto, f.num)
	}
	return f.b, nil
}

func (f field) strOf() (string, error) {
	b, err := f.bytesOf()
	return string(b), err
}

func (f field) varintOf() (uint64, error) {
	if f.wire != 0 {
		return 0, fmt.Errorf("%w: field %d is not a varint", errProto, f.num)
	}
	return f.v, nil
}

// DecodeSigned reads a Signed message.
func DecodeSigned(b []byte) (*Signed, error) {
	var s Signed
	seen := false
	err := fields(b, func(f field) (err error) {
		switch f.num {
		case 1:
			s.Payload, err = f.bytesOf()
			seen = true
		case 2:
			s.Signature, err = f.bytesOf()
		}
		return err
	})
	if err == nil && !seen {
		err = fmt.Errorf("%w: no payload", errProto)
	}
	return &s, err
}

func decodeTimestamp(b []byte) (int64, error) {
	var sec int64
	err := fields(b, func(f field) error {
		if f.num == 1 {
			v, err := f.varintOf()
			sec = int64(v) //nolint:gosec // G115: two's complement, as protobuf encodes int64
			return err
		}
		return nil
	})
	return sec, err
}

// DecodeNames reads a Names message.
func DecodeNames(b []byte) (*Names, error) {
	var n Names
	err := fields(b, func(f field) error {
		switch f.num {
		case 1:
			mb, err := f.bytesOf()
			if err != nil {
				return err
			}
			var p NamedPackage
			if err := fields(mb, func(f field) (err error) {
				switch f.num {
				case 1:
					p.Name, err = f.strOf()
				case 3:
					var tb []byte
					if tb, err = f.bytesOf(); err == nil {
						p.Updated, err = decodeTimestamp(tb)
					}
				}
				return err
			}); err != nil {
				return err
			}
			n.Packages = append(n.Packages, p)
		case 2:
			var err error
			n.Repository, err = f.strOf()
			return err
		}
		return nil
	})
	return &n, err
}

// DecodeVersions reads a Versions message.
func DecodeVersions(b []byte) (*Versions, error) {
	var v Versions
	err := fields(b, func(f field) error {
		switch f.num {
		case 1:
			mb, err := f.bytesOf()
			if err != nil {
				return err
			}
			var p VersionedPackage
			if err := fields(mb, func(f field) error {
				switch f.num {
				case 1:
					var err error
					p.Name, err = f.strOf()
					return err
				case 2:
					s, err := f.strOf()
					p.Versions = append(p.Versions, s)
					return err
				case 3:
					if f.wire == 0 { // unpacked
						p.Retired = append(p.Retired, int32(f.v)) //nolint:gosec // G115: as protobuf reads int32
						return nil
					}
					packed, err := f.bytesOf()
					for err == nil && len(packed) > 0 {
						i, n := binary.Uvarint(packed)
						if n <= 0 {
							return errProto
						}
						p.Retired = append(p.Retired, int32(i)) //nolint:gosec // G115: as protobuf reads int32
						packed = packed[n:]
					}
					return err
				}
				return nil
			}); err != nil {
				return err
			}
			v.Packages = append(v.Packages, p)
		case 2:
			var err error
			v.Repository, err = f.strOf()
			return err
		}
		return nil
	})
	return &v, err
}

// DecodePackage reads a Package message.
func DecodePackage(b []byte) (*Package, error) {
	var p Package
	err := fields(b, func(f field) error {
		switch f.num {
		case 1:
			mb, err := f.bytesOf()
			if err != nil {
				return err
			}
			r, err := decodeRelease(mb)
			if err != nil {
				return err
			}
			p.Releases = append(p.Releases, *r)
		case 2:
			var err error
			p.Name, err = f.strOf()
			return err
		case 3:
			var err error
			p.Repository, err = f.strOf()
			return err
		}
		return nil
	})
	return &p, err
}

func decodeRelease(b []byte) (*Release, error) {
	var r Release
	err := fields(b, func(f field) error {
		var err error
		switch f.num {
		case 1:
			r.Version, err = f.strOf()
		case 2:
			var c []byte
			c, err = f.bytesOf()
			r.InnerChecksum = slices.Clone(c)
		case 3:
			var db []byte
			if db, err = f.bytesOf(); err != nil {
				return err
			}
			var d Dependency
			err = fields(db, func(f field) (err error) {
				switch f.num {
				case 1:
					d.Package, err = f.strOf()
				case 2:
					d.Requirement, err = f.strOf()
				case 3:
					var v uint64
					v, err = f.varintOf()
					d.Optional = v != 0
				case 4:
					d.App, err = f.strOf()
				case 5:
					d.Repository, err = f.strOf()
				}
				return err
			})
			r.Dependencies = append(r.Dependencies, d)
		case 4:
			var rb []byte
			if rb, err = f.bytesOf(); err != nil {
				return err
			}
			ret := &Retirement{}
			err = fields(rb, func(f field) (err error) {
				switch f.num {
				case 1:
					var v uint64
					v, err = f.varintOf()
					ret.Reason = int32(v) //nolint:gosec // G115: as protobuf reads an enum
				case 2:
					ret.Message, err = f.strOf()
				}
				return err
			})
			r.Retired = ret
		case 5:
			var c []byte
			c, err = f.bytesOf()
			r.OuterChecksum = slices.Clone(c)
		case 7:
			var tb []byte
			if tb, err = f.bytesOf(); err == nil {
				r.Published, err = decodeTimestamp(tb)
			}
		}
		return err
	})
	return &r, err
}
