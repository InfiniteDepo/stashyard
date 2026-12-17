// SPDX-License-Identifier: Apache-2.0

package aql

import (
	"fmt"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
)

// The SQL a query compiles to is a condition on one row of artifacts (a), joined with its blob (b, a LEFT JOIN) and
// its repository (r), as artifact.Store.Items reads them. Every expression below is fixed text; values are
// parameters.
const (
	// folderSQL is an item's path in AQL's sense: its folder, "." at the root.
	folderSQL = `(CASE WHEN strpos(a.path, '/') = 0 THEN '.' ELSE left(a.path, length(a.path) - length(split_part(a.path, '/', -1)) - 1) END)`
	// nameSQL is an item's name: its path's last segment.
	nameSQL = `split_part(a.path, '/', -1)`
	// repoKeySQL is the key results name an item's repository by (before aliases): <remote>-cache for a remote.
	repoKeySQL = `(CASE WHEN r.kind = 'remote' THEN r.name || '-cache' ELSE r.name END)`
)

// columns are the SQL expressions of the fields criteria compare.
var columns = map[string]string{
	"path":          folderSQL,
	"name":          nameSQL,
	"size":          "a.size",
	"created":       "a.created_at",
	"modified":      "a.updated_at",
	"updated":       "a.updated_at",
	"created_by":    "coalesce(a.uploaded_by, '')",
	"modified_by":   "coalesce(a.uploaded_by, '')",
	"sha256":        "substr(a.blob_digest, 8)",
	"actual_sha1":   "coalesce(b.sha1, '')",
	"original_sha1": "coalesce(b.sha1, '')",
	"actual_md5":    "coalesce(b.md5, '')",
	"original_md5":  "coalesce(b.md5, '')",
}

// checksumColumns are the blobs columns of the checksum fields, which an $eq looks up by index.
var checksumColumns = map[string]string{"actual_sha1": "sha1", "original_sha1": "sha1", "actual_md5": "md5",
	"original_md5": "md5"}

// sortColumns are the SQL expressions .sort orders by. Text sorts in byte order (COLLATE "C"), as paths are kept.
var sortColumns = map[string]string{
	"repo":        repoKeySQL + ` COLLATE "C"`,
	"path":        folderSQL + ` COLLATE "C"`,
	"name":        nameSQL + ` COLLATE "C"`,
	"type":        "", // every item is a file: no order
	"size":        "a.size",
	"created":     "a.created_at",
	"modified":    "a.updated_at",
	"updated":     "a.updated_at",
	"created_by":  `coalesce(a.uploaded_by, '') COLLATE "C"`,
	"modified_by": `coalesce(a.uploaded_by, '') COLLATE "C"`,
}

// SortExprs are the SQL expressions of q's sort fields, in order (type sorts nothing and has none).
func SortExprs(q *Query) []string {
	var out []string
	for _, f := range q.Sort {
		if e := sortColumns[f]; e != "" {
			out = append(out, e)
		}
	}
	return out
}

var comparators = map[string]string{OpEq: "=", OpNe: "<>", OpGt: ">", OpGte: ">=", OpLt: "<", OpLte: "<=",
	OpMatch: "LIKE", OpNmatch: "NOT LIKE"}

// compiler builds SQL text and its parameters.
type compiler struct {
	b        strings.Builder
	args     []any
	base     int
	readable string
}

func (c *compiler) param(v any) string {
	c.args = append(c.args, v)
	return fmt.Sprintf("$%d", c.base+len(c.args)-1)
}

// Compile compiles q's criteria into an SQL condition whose parameters are numbered from base on, and returns it
// with their values. readable is the placeholder of the caller's array of readable repository ids, which every
// group that narrows the path range repeats, so the (repository_id, path COLLATE "C") index serves each group.
// Repo leaves must have their Repos filled in. The text depends only on the tree's shape: the kinds of its nodes,
// their fields and operators; never on a value.
func Compile(q *Query, base int, readable string) (string, []any) {
	c := &compiler{base: base, readable: readable}
	c.node(q.Criteria)
	return c.b.String(), c.args
}

func (c *compiler) node(n *Node) {
	switch n.Kind {
	case Leaf:
		c.leaf(n)
	case Or:
		c.join(n.Children, " OR ", "FALSE")
	default:
		c.and(n)
	}
}

func (c *compiler) join(children []*Node, sep, empty string) {
	switch len(children) {
	case 0:
		c.b.WriteString(empty)
		return
	case 1:
		c.node(children[0]) // every node writes itself as one term: a leaf has no top-level OR
		return
	}
	c.b.WriteString("(")
	for i, ch := range children {
		if i > 0 {
			c.b.WriteString(sep)
		}
		c.node(ch)
	}
	c.b.WriteString(")")
}

// and writes the conjunction of n's children. When one of them is a path $eq or $match, the files it allows all
// start with a prefix known from the values (pathPrefix); the group then also bounds a.path to that prefix's range
// in byte order, a condition the others imply, which lets the index read only that range.
func (c *compiler) and(n *Node) {
	var path, name *Node
	for _, ch := range n.Children {
		if ch.Kind != Leaf || (ch.Op != OpEq && ch.Op != OpMatch) {
			continue
		}
		switch {
		case ch.Field == "path" && path == nil:
			path = ch
		case ch.Field == "name" && name == nil:
			name = ch
		}
	}
	if path == nil {
		c.join(n.Children, " AND ", "TRUE")
		return
	}
	lo, hi := pathRange(path, name)
	c.b.WriteString("(a.repository_id = ANY(" + c.readable + ") AND a.path COLLATE \"C\" >= " + c.param(lo) +
		" AND a.path COLLATE \"C\" < " + c.param(hi))
	for _, ch := range n.Children {
		c.b.WriteString(" AND ")
		c.node(ch)
	}
	c.b.WriteString(")")
}

// beyond is longer than any stored path (at most 1024 characters) and above it in byte order: every path that
// starts with p is below p+beyond.
var beyond = strings.Repeat(string(rune(0x10FFFF)), 1025)

// pathRange is the range [lo, hi) in byte order of the stored paths a path leaf (and a name leaf of the same group,
// if any) allows: those that start with the literal start of the folder (and, when the folder is exact, of the name).
func pathRange(path, name *Node) (lo, hi string) {
	value := path.Value.(string)
	switch {
	case path.Op == OpMatch && Match(value, "."):
		// The root's files are paths with no folder: only the name narrows them.
		lo = ""
	case path.Op == OpMatch && strings.ContainsAny(value, "*?"):
		lo = literalPrefix(value)
	case value == ".":
		lo = ""
	default:
		lo = value + "/"
	}
	exactFolder := path.Op == OpEq || !strings.ContainsAny(value, "*?")
	if name != nil && exactFolder {
		nv := name.Value.(string)
		if name.Op == OpMatch {
			nv = literalPrefix(nv)
		}
		lo += nv
	}
	if upper, ok := artifact.PrefixUpper(lo); ok {
		return lo, upper
	}
	return lo, lo + beyond
}

// literalPrefix is pattern's start before its first wildcard.
func literalPrefix(pattern string) string {
	if i := strings.IndexAny(pattern, "*?"); i >= 0 {
		return pattern[:i]
	}
	return pattern
}

// likeEscape is the LIKE pattern of an AQL pattern: '*' is any run of characters, '?' any one; everything else,
// including LIKE's own '%', '_' and '\', stands for itself.
func likeEscape(pattern string) string {
	var b strings.Builder
	for _, r := range pattern {
		switch r {
		case '*':
			b.WriteByte('%')
		case '?':
			b.WriteByte('_')
		case '%', '_', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (c *compiler) leaf(n *Node) {
	cmp := comparators[n.Op]
	value := n.Value
	if n.Op == OpMatch || n.Op == OpNmatch {
		value = likeEscape(n.Value.(string))
	}
	switch {
	case n.Property != "":
		// A property criterion holds when the item has the property with such a value; $ne and $nmatch hold when it
		// has no such value (which is what the JFrog CLI's --exclude-props means). "@*" is any key.
		not, op := "", cmp
		switch n.Op {
		case OpNe:
			not, op = "NOT ", "="
		case OpNmatch:
			not, op = "NOT ", "LIKE"
		}
		key := ""
		if n.Property != AnyProperty {
			key = " AND p.key = " + c.param(n.Property)
		}
		c.b.WriteString(not + "EXISTS (SELECT 1 FROM artifact_properties p WHERE p.artifact_id = a.id" + key +
			" AND p.value " + op + " " + c.param(value) + ")")
	case n.Field == "repo":
		not := ""
		if n.Op == OpNe || n.Op == OpNmatch {
			not = "NOT "
		}
		repos := n.Repos
		if repos == nil {
			repos = []int64{}
		}
		c.b.WriteString("(" + not + "a.repository_id = ANY(" + c.param(repos) + "::bigint[]))")
	case n.Field == "type":
		// Every item is a file: the leaf holds for all or none, which its value decides.
		c.b.WriteString(c.param(TypeHolds(n)) + "::boolean")
	case n.Field == "sha256" && (n.Op == OpEq || n.Op == OpNe):
		c.b.WriteString("a.blob_digest " + cmp + " " + c.param("sha256:"+n.Value.(string)))
	case checksumColumns[n.Field] != "" && n.Op == OpEq:
		// The blobs with that checksum first (blobs_sha1, blobs_md5), then their files in the readable repositories
		// (artifacts_blob_digest_repository): never every file's blob. An empty value matches, as the general form's
		// coalesce does, the files whose checksum is not known yet: the second branch, which a one-time filter on the
		// parameter skips for any other value. The SQL is the same for every value (FuzzAQL checks it), so a
		// prepared statement's generic plan serves them all.
		col, v := checksumColumns[n.Field], c.param(value)
		c.b.WriteString("a.blob_digest IN (SELECT digest FROM blobs WHERE " + col + " = " + v +
			" UNION ALL SELECT digest FROM blobs WHERE " + v + " = '' AND coalesce(" + col + ", '') = '')")
	case n.Field == "name" && (n.Op == OpEq || n.Op == OpMatch):
		// A file's name ends its path, so a path ending with the name is implied: said in SQL, the trigram index on
		// paths (artifacts_path_trgm, where pg_trgm is available) can find the few files with that name among many,
		// where the name alone is computed from every path read. Always both, so the SQL depends only on the query.
		suffix := value.(string)
		if n.Op == OpEq {
			suffix = strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(n.Value.(string))
		}
		c.b.WriteString("(" + nameSQL + " " + cmp + " " + c.param(value) + " AND a.path LIKE " + c.param("%"+suffix) + ")")
	default:
		c.b.WriteString(columns[n.Field] + " " + cmp + " " + c.param(value))
	}
}

// TypeHolds reports whether a type leaf holds for files, the only items stored: folders match nothing in v1.
func TypeHolds(n *Node) bool {
	file := n.Value == "file" || n.Value == "any"
	if n.Op == OpNe {
		return n.Value == "folder"
	}
	return file
}

// Match reports whether s matches an AQL pattern: '*' matches any run of characters, '?' any one.
func Match(pattern, s string) bool {
	p, t := []rune(pattern), []rune(s)
	// Iterative matching with one backtrack point, linear in practice and never exponential.
	pi, ti, star, mark := 0, 0, -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ti
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
