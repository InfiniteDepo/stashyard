// SPDX-License-Identifier: Apache-2.0

// Package aql parses the subset of JFrog's Artifactory Query Language that Stashyard serves at
// /artifactory/api/search/aql (ADR 0020, "AQL subset"), and compiles it into SQL.
//
// The text is parsed, never pasted: a hand-written scanner reads items.find(...) and its modifiers, encoding/json
// reads the criteria token by token (so a key given twice is kept, as the JFrog CLI sends it), and the result is a
// typed tree. Compile turns the tree into SQL from fixed fragments only: field names come from an allowlist, every
// value is a parameter, and the SQL text depends only on the shape of the tree, never on a value.
package aql

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ErrInvalid wraps every refusal of a query: its message says what is wrong, and only that.
var ErrInvalid = errors.New("invalid AQL query")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Bounds of a query (ADR 0020, "Cost limits").
const (
	// MaxDepth is the deepest nesting of $and and $or.
	MaxDepth = 8
	// MaxCriteria is the most criteria (field and property comparisons) in a query.
	MaxCriteria = 64
	// MaxPropertyCriteria is the most property comparisons ("@key") in a query.
	MaxPropertyCriteria = 16
	// MaxSortFields is the most fields a .sort names.
	MaxSortFields = 8
	// maxNumber bounds .offset and .limit as written (digits), before the caller's own bounds.
	maxNumber = 1_000_000_000
	// maxPropertyKey is the longest property key, as stored (artifact_properties.key).
	maxPropertyKey = 128
)

// AnyProperty is the Property of a leaf on any property key ("@*").
const AnyProperty = "*"

// Kind is a node's kind.
type Kind int

// Kinds of node.
const (
	// And holds when every child holds (a criteria object, or $and).
	And Kind = iota
	// Or holds when some child holds ($or).
	Or
	// Leaf compares a field or a property with a value.
	Leaf
)

// Operators.
const (
	OpEq     = "$eq"
	OpNe     = "$ne"
	OpMatch  = "$match"
	OpNmatch = "$nmatch"
	OpGt     = "$gt"
	OpGte    = "$gte"
	OpLt     = "$lt"
	OpLte    = "$lte"
)

// Node is a node of the criteria tree.
type Node struct {
	Kind     Kind
	Children []*Node // And, Or
	// Field is the item field a leaf compares (Fields), or "" for a property.
	Field string
	// Property is the key of the property a leaf compares ("@key" without the "@"); AnyProperty for any key.
	Property string
	Op       string
	// Value is the leaf's value: a string, or for size an int64, for created, modified and updated a time.Time.
	Value any
	// Repos are the repositories a repo leaf names (its value, or those its pattern matches), filled in by the
	// caller before Compile: a $ne or $nmatch leaf holds for the others.
	Repos []int64
}

// field describes an item field: the operators it takes and the type of its values.
type field struct {
	ops  []string
	kind string // "text", "size", "time", "type"
}

var (
	textOps  = []string{OpEq, OpNe, OpMatch, OpNmatch}
	orderOps = []string{OpEq, OpNe, OpGt, OpGte, OpLt, OpLte}
)

// Fields are the item fields criteria may compare. original_* are equal to actual_*: content is stored once.
var Fields = map[string]field{
	"repo":          {textOps, "text"},
	"path":          {textOps, "text"},
	"name":          {textOps, "text"},
	"type":          {[]string{OpEq, OpNe}, "type"},
	"size":          {orderOps, "size"},
	"created":       {orderOps, "time"},
	"modified":      {orderOps, "time"},
	"updated":       {orderOps, "time"},
	"created_by":    {textOps, "text"},
	"modified_by":   {textOps, "text"},
	"sha256":        {textOps, "text"},
	"actual_sha1":   {textOps, "text"},
	"actual_md5":    {textOps, "text"},
	"original_sha1": {textOps, "text"},
	"original_md5":  {textOps, "text"},
}

// OutputFields are the fields results may show, in the order they show them.
var OutputFields = []string{"repo", "path", "name", "type", "size", "created", "created_by", "modified",
	"modified_by", "updated", "actual_md5", "actual_sha1", "original_md5", "original_sha1", "sha256"}

// DefaultOutput are the fields results show without .include, as Artifactory's items domain does.
var DefaultOutput = []string{"repo", "path", "name", "type", "size", "created", "created_by", "modified",
	"modified_by", "updated"}

// sortFields are the fields .sort takes.
var sortFields = []string{"repo", "path", "name", "type", "size", "created", "created_by", "modified", "modified_by",
	"updated"}

// Query is a parsed query.
type Query struct {
	// Criteria is the root of the criteria tree: an And node.
	Criteria *Node
	// Output are the item fields results show, in OutputFields order; repo, path and name always are.
	Output []string
	// Properties reports whether results show their properties (.include("property") or "property.*").
	Properties bool
	// Sort are the fields results are sorted by, Desc whether descending; none for the server's order.
	Sort []string
	Desc bool
	// Offset and Limit are .offset and .limit; HasLimit reports whether .limit was given.
	Offset   int
	Limit    int
	HasLimit bool
}

// Leaves calls fn for every leaf of the tree under n.
func (n *Node) Leaves(fn func(*Node)) {
	if n.Kind == Leaf {
		fn(n)
		return
	}
	for _, c := range n.Children {
		c.Leaves(fn)
	}
}

// Parse parses a query: items.find(<criteria>) followed by at most one each of .include(...), .sort(...),
// .offset(n) and .limit(n), in any order.
func Parse(text string) (*Query, error) {
	if !utf8.ValidString(text) {
		return nil, invalid("the query is not valid UTF-8")
	}
	s := &scanner{src: text}
	s.space()
	domain := s.ident()
	if domain == "" {
		return nil, invalid("the query must start with items.find(...)")
	}
	for s.peek('.') {
		s.pos++
		next := s.ident()
		if next == "" {
			return nil, invalid("expected a name after '.' at offset %d", s.pos)
		}
		domain += "." + next
	}
	switch {
	case domain == "items.find":
	case strings.HasSuffix(domain, ".find"):
		return nil, invalid("only the items domain is supported (items.find), not %s", strings.TrimSuffix(domain, ".find"))
	default:
		return nil, invalid("the query must start with items.find(...)")
	}
	body, err := s.args()
	if err != nil {
		return nil, err
	}
	q := &Query{}
	if strings.TrimSpace(body) == "" {
		q.Criteria = &Node{Kind: And}
	} else if q.Criteria, err = parseCriteria(body); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	include := []string(nil)
	for {
		s.space()
		if s.pos == len(s.src) {
			break
		}
		if !s.peek('.') {
			return nil, invalid("unexpected %q at offset %d", s.rest(10), s.pos)
		}
		s.pos++
		name := s.ident()
		if seen[name] {
			return nil, invalid(".%s is given twice", name)
		}
		seen[name] = true
		arg, err := s.args()
		if err != nil {
			return nil, err
		}
		switch name {
		case "include":
			if include, err = parseInclude(arg); err != nil {
				return nil, err
			}
		case "sort":
			if q.Sort, q.Desc, err = parseSort(arg); err != nil {
				return nil, err
			}
		case "offset":
			if q.Offset, err = parseNumber("offset", arg); err != nil {
				return nil, err
			}
		case "limit":
			if q.Limit, err = parseNumber("limit", arg); err != nil {
				return nil, err
			}
			q.HasLimit = true
		case "transitive", "distinct":
			return nil, invalid(".%s() is not supported", name)
		case "":
			return nil, invalid("expected a modifier name after '.'")
		default:
			return nil, invalid("unknown modifier .%s", name)
		}
	}
	q.Output, q.Properties = output(include, seen["include"])
	return q, nil
}

// scanner reads the text around the criteria: names, and the parenthesised arguments of each part.
type scanner struct {
	src string
	pos int
}

func (s *scanner) space() {
	for s.pos < len(s.src) && strings.IndexByte(" \t\r\n", s.src[s.pos]) >= 0 {
		s.pos++
	}
}

func (s *scanner) peek(c byte) bool { return s.pos < len(s.src) && s.src[s.pos] == c }

func (s *scanner) rest(n int) string {
	r := s.src[s.pos:]
	if len(r) > n {
		r = r[:n]
	}
	return r
}

// ident reads a name: letters, digits and '_'.
func (s *scanner) ident() string {
	start := s.pos
	for s.pos < len(s.src) {
		if !isNameByte(s.src[s.pos]) {
			break
		}
		s.pos++
	}
	return s.src[start:s.pos]
}

func isNameByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// args reads "(...)" after optional space, and returns what is between the parentheses: up to the ')' that closes
// the '(' outside every JSON string, brackets and braces.
func (s *scanner) args() (string, error) {
	s.space()
	if !s.peek('(') {
		return "", invalid("expected '(' at offset %d", s.pos)
	}
	s.pos++
	start, depth, inString := s.pos, 0, false
	for ; s.pos < len(s.src); s.pos++ {
		c := s.src[s.pos]
		switch {
		case inString && c == '\\':
			s.pos++
		case c == '"':
			inString = !inString
		case inString:
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			depth--
		case c == ')':
			if depth == 0 {
				arg := s.src[start:s.pos]
				s.pos++
				return arg, nil
			}
			depth--
		}
	}
	return "", invalid("a '(' is never closed")
}

// parseCriteria parses the criteria object of items.find.
func parseCriteria(text string) (*Node, error) {
	d := json.NewDecoder(strings.NewReader(text))
	d.UseNumber()
	p := &criteriaParser{d: d}
	tok, err := p.token()
	if err != nil {
		return nil, err
	}
	if tok != json.Delim('{') {
		return nil, invalid("the criteria must be a JSON object")
	}
	root, err := p.object(0, And)
	if err != nil {
		return nil, err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, invalid("unexpected text after the criteria")
	}
	return root, nil
}

type criteriaParser struct {
	d          *json.Decoder
	criteria   int
	properties int
}

func (p *criteriaParser) token() (json.Token, error) {
	tok, err := p.d.Token()
	if err != nil {
		if errors.Is(err, io.EOF) {
			return nil, invalid("the criteria end too early")
		}
		var syn *json.SyntaxError
		if errors.As(err, &syn) {
			return nil, invalid("the criteria are not valid JSON at offset %d", syn.Offset)
		}
		return nil, invalid("the criteria are not valid JSON")
	}
	return tok, nil
}

// object parses the members of an object whose '{' was read, at $and/$or nesting depth. As in Artifactory, the
// members combine as the array holding the object does: all must hold at the top and in an $and, one in an $or
// (which is why the JFrog CLI wraps each repo, path and name triple of an $or in an $and, and why its exclusion
// "$or":[{"path":{"$nmatch":...},"name":{"$nmatch":...}}] drops only what both patterns match).
func (p *criteriaParser) object(depth int, kind Kind) (*Node, error) {
	n := &Node{Kind: kind}
	for {
		tok, err := p.token()
		if err != nil {
			return nil, err
		}
		if tok == json.Delim('}') {
			return n, nil
		}
		key, ok := tok.(string)
		if !ok {
			return nil, invalid("the criteria are not valid JSON")
		}
		child, err := p.member(key, depth)
		if err != nil {
			return nil, err
		}
		n.Children = append(n.Children, child)
	}
}

// member parses the value of key in a criteria object.
func (p *criteriaParser) member(key string, depth int) (*Node, error) {
	switch {
	case key == "$and" || key == "$or":
		return p.group(key, depth+1)
	case strings.HasPrefix(key, "$"):
		return nil, invalid("%s is not supported here: criteria take $and, $or, fields and @properties", key)
	case strings.HasPrefix(key, "@"):
		prop := key[1:]
		// "@*" is any key: the JFrog CLI asks for the items with any property ({"@*":{"$match":"*"}}) to fetch
		// properties after a sorted or limited search. Other patterns of keys are refused.
		if prop != AnyProperty && strings.ContainsAny(prop, "*?") {
			return nil, invalid("a property key cannot be a pattern (%s); only @* (any key) is", key)
		}
		if prop == "" || len(prop) > maxPropertyKey {
			return nil, invalid("a property key must be 1 to %d bytes", maxPropertyKey)
		}
		return p.comparison(key, "", prop, depth)
	}
	if _, ok := Fields[key]; ok {
		return p.comparison(key, key, "", depth)
	}
	if strings.Contains(key, ".") {
		return nil, invalid("%s: only the fields of items are supported, not other domains", key)
	}
	return nil, invalid("unknown field %s", key)
}

// group parses the array of objects of $and or $or.
func (p *criteriaParser) group(key string, depth int) (*Node, error) {
	if depth > MaxDepth {
		return nil, invalid("$and and $or are nested more than %d deep", MaxDepth)
	}
	tok, err := p.token()
	if err != nil {
		return nil, err
	}
	if tok != json.Delim('[') {
		return nil, invalid("%s takes an array of objects", key)
	}
	n := &Node{Kind: And}
	if key == "$or" {
		n.Kind = Or
	}
	for {
		tok, err := p.token()
		if err != nil {
			return nil, err
		}
		if tok == json.Delim(']') {
			break
		}
		if tok != json.Delim('{') {
			return nil, invalid("%s takes an array of objects", key)
		}
		child, err := p.object(depth, n.Kind)
		if err != nil {
			return nil, err
		}
		n.Children = append(n.Children, child)
	}
	if len(n.Children) == 0 {
		return nil, invalid("%s takes at least one object", key)
	}
	return n, nil
}

// comparison parses the value of a field or property: a value ($eq), or an object of operators, every one of which
// must hold.
func (p *criteriaParser) comparison(key, fieldName, prop string, depth int) (*Node, error) {
	tok, err := p.token()
	if err != nil {
		return nil, err
	}
	if tok != json.Delim('{') {
		return p.leaf(key, fieldName, prop, OpEq, tok)
	}
	n := &Node{Kind: And}
	for {
		tok, err := p.token()
		if err != nil {
			return nil, err
		}
		if tok == json.Delim('}') {
			break
		}
		op, _ := tok.(string)
		val, err := p.token()
		if err != nil {
			return nil, err
		}
		leaf, err := p.leaf(key, fieldName, prop, op, val)
		if err != nil {
			return nil, err
		}
		n.Children = append(n.Children, leaf)
	}
	switch len(n.Children) {
	case 0:
		return nil, invalid("%s: give a value or an operator", key)
	case 1:
		return n.Children[0], nil
	}
	return n, nil
}

// leaf builds one comparison, checking the operator and the value against the field.
func (p *criteriaParser) leaf(key, fieldName, prop, op string, tok json.Token) (*Node, error) {
	switch op {
	case "$msp", "$before", "$last":
		return nil, invalid("%s is not supported", op)
	}
	kind, ops := "text", textOps
	if fieldName != "" {
		f := Fields[fieldName]
		kind, ops = f.kind, f.ops
	}
	if !slices.Contains(ops, op) {
		if slices.Contains(orderOps, op) || slices.Contains(textOps, op) {
			return nil, invalid("%s does not take %s", key, op)
		}
		return nil, invalid("unknown operator %q", op)
	}
	if p.criteria++; p.criteria > MaxCriteria {
		return nil, invalid("more than %d criteria", MaxCriteria)
	}
	if prop != "" {
		if p.properties++; p.properties > MaxPropertyCriteria {
			return nil, invalid("more than %d property criteria", MaxPropertyCriteria)
		}
	}
	var s string
	switch v := tok.(type) {
	case string:
		s = v
	case json.Number:
		if kind != "size" && prop == "" {
			return nil, invalid("%s takes a string", key)
		}
		s = v.String()
	case json.Delim:
		return nil, invalid("%s: an operator takes a string or a number, not an object or an array", key)
	default:
		return nil, invalid("%s takes a string or a number", key)
	}
	n := &Node{Kind: Leaf, Field: fieldName, Property: prop, Op: op, Value: s}
	switch kind {
	case "size":
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v < 0 {
			return nil, invalid("%s takes a whole number of bytes", key)
		}
		n.Value = v
	case "time":
		t, err := parseTime(s)
		if err != nil {
			return nil, invalid("%s takes a time such as 2026-01-02T15:04:05.000Z or a date such as 2026-01-02", key)
		}
		n.Value = t
	case "type":
		if s != "file" && s != "folder" && s != "any" {
			return nil, invalid("type is file, folder or any")
		}
	}
	return n, nil
}

// parseTime parses an RFC 3339 time, with or without fractions, or a date (midnight UTC).
func parseTime(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000Z0700", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("not a time")
}

// parseInclude parses the fields of .include: JSON strings, separated by commas.
func parseInclude(arg string) ([]string, error) {
	var fields []string
	if err := json.Unmarshal([]byte("["+arg+"]"), &fields); err != nil {
		return nil, invalid(".include takes field names as quoted strings")
	}
	if len(fields) > len(OutputFields)+4 {
		return nil, invalid(".include names too many fields")
	}
	for _, f := range fields {
		switch {
		case f == "*", f == "property", f == "property.*", f == "property.key", f == "property.value",
			slices.Contains(OutputFields, f):
		case f == "depth":
			return nil, invalid(".include: depth is not supported")
		case strings.HasPrefix(f, "@"):
			return nil, invalid(".include: single properties are not supported: include \"property\"")
		case strings.Contains(f, "."):
			return nil, invalid(".include: %s: only the fields of items are supported, not other domains", f)
		default:
			return nil, invalid(".include: unknown field %s", f)
		}
	}
	return fields, nil
}

// output is the fields results show, and whether they show properties.
func output(include []string, given bool) ([]string, bool) {
	want := map[string]bool{"repo": true, "path": true, "name": true}
	props := false
	if !given {
		for _, f := range DefaultOutput {
			want[f] = true
		}
	}
	for _, f := range include {
		switch {
		case f == "*":
			for _, o := range OutputFields {
				want[o] = true
			}
		case strings.HasPrefix(f, "property"):
			props = true
		default:
			want[f] = true
		}
	}
	var out []string
	for _, f := range OutputFields {
		if want[f] {
			out = append(out, f)
		}
	}
	return out, props
}

// parseSort parses .sort({"$asc": [fields]}) or .sort({"$desc": [fields]}).
func parseSort(arg string) ([]string, bool, error) {
	var spec map[string][]string
	d := json.NewDecoder(strings.NewReader(arg))
	d.DisallowUnknownFields()
	if err := d.Decode(&spec); err != nil || len(spec) != 1 {
		return nil, false, invalid(`.sort takes {"$asc": [fields]} or {"$desc": [fields]}`)
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, false, invalid(`.sort takes {"$asc": [fields]} or {"$desc": [fields]}`)
	}
	for dir, fields := range spec {
		if dir != "$asc" && dir != "$desc" {
			return nil, false, invalid(`.sort takes {"$asc": [fields]} or {"$desc": [fields]}`)
		}
		if len(fields) == 0 || len(fields) > MaxSortFields {
			return nil, false, invalid(".sort takes 1 to %d fields", MaxSortFields)
		}
		for i, f := range fields {
			if !slices.Contains(sortFields, f) {
				return nil, false, invalid(".sort: cannot sort by %s", f)
			}
			if slices.Contains(fields[:i], f) {
				return nil, false, invalid(".sort: %s is given twice", f)
			}
		}
		return fields, dir == "$desc", nil
	}
	return nil, false, nil // not reached
}

// parseNumber parses the argument of .offset or .limit.
func parseNumber(name, arg string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(arg))
	if err != nil || n < 0 || n > maxNumber {
		return 0, invalid(".%s takes a whole number from 0 to %d", name, maxNumber)
	}
	return n, nil
}
