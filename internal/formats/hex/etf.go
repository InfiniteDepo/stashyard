// SPDX-License-Identifier: Apache-2.0

package hex

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"unicode/utf8"
)

// The Hex API's clients (mix, rebar3) send and accept application/vnd.hex+erlang: Erlang's external term format.
// encodeETF writes the values the server answers with; decodeETF reads the subset a client sends (maps, binaries,
// atoms, integers, lists, tuples), without ever creating atoms or other resources, within a nesting bound.

const etfContentType = "application/vnd.hex+erlang"

const (
	etfVersion   = 131
	etfSmallInt  = 97
	etfInt       = 98
	etfFloat     = 70
	etfAtom      = 100
	etfSmallTup  = 104
	etfLargeTup  = 105
	etfNil       = 106
	etfString    = 107
	etfList      = 108
	etfBinary    = 109
	etfSmallBig  = 110
	etfAtomUTF8  = 118
	etfSmallAtom = 119
	etfMap       = 116
)

// encodeETF encodes v: maps with string keys (as binaries), strings (binaries), bools and nil (atoms), integers,
// floats and slices (lists).
func encodeETF(v any) ([]byte, error) {
	b := []byte{etfVersion}
	return appendETF(b, v)
}

// appendAtom appends one of the few atoms the encoder writes (nil, true, false): short ones.
func appendAtom(b []byte, a string) []byte {
	b = append(b, etfSmallAtom, byte(len(a))) //nolint:gosec // G115: the atoms above are shorter than 256 bytes
	return append(b, a...)
}

func appendETF(b []byte, v any) ([]byte, error) {
	var err error
	switch x := v.(type) {
	case nil:
		return appendAtom(b, "nil"), nil
	case bool:
		if x {
			return appendAtom(b, "true"), nil
		}
		return appendAtom(b, "false"), nil
	case string:
		b = append(b, etfBinary)
		b = binary.BigEndian.AppendUint32(b, uint32(len(x))) //nolint:gosec // G115: answers are small
		return append(b, x...), nil
	case int:
		return appendInt(b, int64(x)), nil
	case int64:
		return appendInt(b, x), nil
	case float64:
		b = append(b, etfFloat)
		return binary.BigEndian.AppendUint64(b, math.Float64bits(x)), nil
	case []any:
		if len(x) == 0 {
			return append(b, etfNil), nil
		}
		b = append(b, etfList)
		b = binary.BigEndian.AppendUint32(b, uint32(len(x))) //nolint:gosec // G115: answers are small
		for _, e := range x {
			if b, err = appendETF(b, e); err != nil {
				return nil, err
			}
		}
		return append(b, etfNil), nil
	case []map[string]any:
		l := make([]any, len(x))
		for i, m := range x {
			l[i] = m
		}
		return appendETF(b, l)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b = append(b, etfMap)
		b = binary.BigEndian.AppendUint32(b, uint32(len(x))) //nolint:gosec // G115: answers are small
		for _, k := range keys {
			if b, err = appendETF(b, k); err != nil {
				return nil, err
			}
			if b, err = appendETF(b, x[k]); err != nil {
				return nil, err
			}
		}
		return b, nil
	}
	return nil, fmt.Errorf("cannot encode %T as an Erlang term", v)
}

func appendInt(b []byte, n int64) []byte {
	if n >= 0 && n <= math.MaxUint8 {
		return append(b, etfSmallInt, uint8(n))
	}
	if n >= math.MinInt32 && n <= math.MaxInt32 {
		b = append(b, etfInt)
		return binary.BigEndian.AppendUint32(b, uint32(int32(n))) //nolint:gosec // G115: in range (above)
	}
	sign, u := byte(0), uint64(n) //nolint:gosec // G115: n is not negative here, or replaced below
	if n < 0 {
		sign, u = 1, uint64(-(n+1))+1 //nolint:gosec // G115: -(n+1) is not negative, and MinInt64 does not overflow
	}
	var digits []byte
	for u > 0 {
		digits, u = append(digits, byte(u)), u>>8
	}
	b = append(b, etfSmallBig, byte(len(digits)), sign) //nolint:gosec // G115: a uint64 has at most 8 digits
	return append(b, digits...)
}

var errETF = errors.New("the body is not a valid Erlang term")

// maxETFDepth bounds nesting, and maxETFItems the elements of all lists, tuples and maps together.
const (
	maxETFDepth = 16
	maxETFItems = 1 << 16
)

type etfReader struct {
	b     []byte
	items int
}

// decodeETF decodes a term: maps become map[string]any (binary or atom keys), binaries and strings string, atoms
// atom (true, false and nil as bool and nil), integers int64, lists and tuples []any.
func decodeETF(b []byte) (any, error) {
	if len(b) == 0 || b[0] != etfVersion {
		return nil, errETF
	}
	r := &etfReader{b: b[1:]}
	v, err := r.term(0)
	if err == nil && len(r.b) != 0 {
		err = fmt.Errorf("%w: trailing bytes", errETF)
	}
	return v, err
}

func (r *etfReader) take(n int) ([]byte, error) {
	if n < 0 || n > len(r.b) {
		return nil, errETF
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out, nil
}

func (r *etfReader) u8() (int, error) {
	b, err := r.take(1)
	if err != nil {
		return 0, err
	}
	return int(b[0]), nil
}

func (r *etfReader) u16() (int, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return int(binary.BigEndian.Uint16(b)), nil
}

func (r *etfReader) u32() (int, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(r.b)) { // every element takes at least a byte
		return 0, errETF
	}
	return int(n), nil
}

func (r *etfReader) count(n int) error {
	if r.items += n; r.items > maxETFItems {
		return fmt.Errorf("%w: too many elements", errETF)
	}
	return nil
}

func atomValue(s string) any {
	switch s {
	case "true":
		return true
	case "false":
		return false
	case "nil", "undefined":
		return nil
	}
	return atom(s)
}

func (r *etfReader) term(depth int) (any, error) {
	if depth > maxETFDepth {
		return nil, fmt.Errorf("%w: nested too deeply", errETF)
	}
	tag, err := r.u8()
	if err != nil {
		return nil, err
	}
	switch tag {
	case etfSmallInt:
		n, err := r.u8()
		return int64(n), err
	case etfInt:
		b, err := r.take(4)
		if err != nil {
			return nil, err
		}
		return int64(int32(binary.BigEndian.Uint32(b))), nil //nolint:gosec // G115: a signed 32-bit integer
	case etfSmallBig:
		n, err := r.u8()
		if err != nil {
			return nil, err
		}
		sign, err := r.u8()
		if err != nil {
			return nil, err
		}
		digits, err := r.take(n)
		if err != nil || n > 8 {
			return nil, fmt.Errorf("%w: integer out of range", errETF)
		}
		var u uint64
		for i := len(digits) - 1; i >= 0; i-- {
			u = u<<8 | uint64(digits[i])
		}
		if sign != 0 {
			if u > 1<<63 {
				return nil, fmt.Errorf("%w: integer out of range", errETF)
			}
			if u == 1<<63 {
				return int64(math.MinInt64), nil
			}
			return -int64(u), nil //nolint:gosec // G115: u is below 1<<63 (above)
		}
		if u > math.MaxInt64 {
			return nil, fmt.Errorf("%w: integer out of range", errETF)
		}
		return int64(u), nil
	case etfFloat:
		b, err := r.take(8)
		if err != nil {
			return nil, err
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b)), nil
	case etfAtom, etfAtomUTF8:
		n, err := r.u16()
		if err != nil {
			return nil, err
		}
		b, err := r.take(n)
		if err != nil {
			return nil, err
		}
		return atomValue(string(b)), nil
	case etfSmallAtom:
		n, err := r.u8()
		if err != nil {
			return nil, err
		}
		b, err := r.take(n)
		if err != nil {
			return nil, err
		}
		return atomValue(string(b)), nil
	case etfBinary:
		n, err := r.u32()
		if err != nil {
			return nil, err
		}
		b, err := r.take(n)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(b) {
			return nil, fmt.Errorf("%w: a binary is not UTF-8", errETF)
		}
		return string(b), nil
	case etfString:
		n, err := r.u16()
		if err != nil {
			return nil, err
		}
		b, err := r.take(n)
		return string(b), err
	case etfNil:
		return []any{}, nil
	case etfList, etfSmallTup, etfLargeTup:
		var n int
		switch tag {
		case etfSmallTup:
			n, err = r.u8()
		default:
			n, err = r.u32()
		}
		if err != nil {
			return nil, err
		}
		if err := r.count(n); err != nil {
			return nil, err
		}
		// Preallocate only a little: count bounds n by the input left and maxETFItems, not by what is cheap.
		capacity := n
		if capacity > 64 {
			capacity = 64
		}
		out := make([]any, 0, capacity)
		for range n {
			v, err := r.term(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		if tag == etfList {
			tail, err := r.term(depth + 1)
			if err != nil {
				return nil, err
			}
			if l, ok := tail.([]any); !ok || len(l) != 0 {
				return nil, fmt.Errorf("%w: an improper list", errETF)
			}
		}
		return slices.Clip(out), nil
	case etfMap:
		n, err := r.u32()
		if err != nil {
			return nil, err
		}
		if err := r.count(n); err != nil {
			return nil, err
		}
		capacity := n // preallocate only a little, as for lists
		if capacity > 64 {
			capacity = 64
		}
		out := make(map[string]any, capacity)
		for range n {
			k, err := r.term(depth + 1)
			if err != nil {
				return nil, err
			}
			v, err := r.term(depth + 1)
			if err != nil {
				return nil, err
			}
			var key string
			switch kk := k.(type) {
			case string:
				key = kk
			case atom:
				key = string(kk)
			default:
				continue // keys the server never reads
			}
			out[key] = v
		}
		return out, nil
	}
	return nil, fmt.Errorf("%w: unsupported term type %d", errETF, tag)
}
