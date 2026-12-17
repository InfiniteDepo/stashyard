// SPDX-License-Identifier: Apache-2.0

package aql

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// cliQueries are queries as jfrog-client-go's aqlquerybuilder.go builds them (v1.55.0) for jf rt download, search
// and delete: patterns, the root, exclusions, --props and --exclude-props, --include-dirs, --sort-by, --limit, and
// the property fetch it sends after a sorted or limited search.
var cliQueries = []string{
	`items.find({"$or":[{"$and":[{"repo":"repo-local","path":{"$match":"*"},"name":{"$match":"*"}}]}]}).include("name","repo","path","actual_md5","actual_sha1","sha256","size","type","modified","created","property")`,
	`items.find({"$or":[{"$and":[{"repo":{"$match":"repo-w*"},"path":{"$match":"*"},"name":{"$match":"*ldcard"}}]},{"$and":[{"repo":{"$match":"repo-w*ldcard"},"path":{"$match":"*"},"name":{"$match":"*"}}]}]}).include("name","repo","path","actual_md5","actual_sha1","sha256","size","type","modified","created")`,
	`items.find({"path":{"$ne":"."},"$or":[{"$and":[{"repo":"repo-local2","path":{"$match":"a*b*c/dd"},"name":{"$match":"*"}}]},{"$and":[{"repo":"repo-local2","path":{"$match":"a*b*c/dd/*"},"name":{"$match":"*"}}]}]}).include("name","repo","path","actual_md5","actual_sha1","sha256","size","type","modified","created")`,
	`items.find({"$or":[{"$and":[{"repo":"repo-local","path":".","name":{"$match":"*"}}]}]}).include("name","repo","path","actual_md5","actual_sha1","sha256","size","type")`,
	`items.find({"type":"any","$or":[{"$and":[{"repo":"jf-files","path":"up","name":"small.bin"}]}]}).include("name","repo","path","actual_md5","actual_sha1","sha256","size","type","modified","created")`,
	`items.find({"$or":[{"path":{"$nmatch":"*"},"name":{"$nmatch":"*.tmp"}}],"$or":[{"repo":{"$nmatch":"other"},"path":{"$nmatch":"x"},"name":{"$nmatch":"*"}}],"$or":[{"$and":[{"repo":"r","path":{"$match":"*"},"name":{"$match":"*"}}]}]})`,
	`items.find({"$and":[{"@build.name":"jf-test"}],"$or":[{"@team":{"$ne":"infra"}}],"$or":[{"$and":[{"repo":"r","path":{"$match":"*"},"name":{"$match":"*"}}]}]}).include("name","repo","path","actual_md5","actual_sha1","sha256","size","type","modified","created")`,
	`items.find({"$or":[{"$and":[{"repo":"r","path":{"$match":"*"},"name":{"$match":"*"}}]}]}).include("name","repo","path","actual_md5","actual_sha1","sha256","size","type","modified","created").sort({"$desc":["created","name"]}).offset(2).limit(5)`,
	`items.find({"$and":[{"$or":[{"$and":[{"repo":"r","path":{"$match":"*"},"name":{"$match":"*"}}]}]},{"$or":[{"@k":"v"}]}]}).include("name","repo","path","actual_sha1","property")`,
	`items.find({"type": "file", "repo": "r", "path": {"$match": "a/b"}}).sort({"$desc":["created"]}).limit(1)`,
	`items.find({"$and":[{"$or":[{"$and":[{"repo":"r","path":{"$match":"*"},"name":{"$match":"*"}}]}]},{"$or":[{"@*":{"$match":"*"}}]}]}).include("name","repo","path","actual_sha1","property")`,
}

func mustParse(t *testing.T, s string) *Query {
	t.Helper()
	q, err := Parse(s)
	if err != nil {
		t.Fatalf("Parse(%s): %v", s, err)
	}
	return q
}

func TestParseCLIQueries(t *testing.T) {
	for _, s := range cliQueries {
		q := mustParse(t, s)
		if err := checkLimits(q); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	q := mustParse(t, cliQueries[7])
	if !reflect.DeepEqual(q.Sort, []string{"created", "name"}) || !q.Desc || q.Offset != 2 || q.Limit != 5 ||
		!q.HasLimit || q.Properties {
		t.Errorf("modifiers = %+v", q)
	}
	if got := strings.Join(q.Output, ","); got != "repo,path,name,type,size,created,modified,actual_md5,actual_sha1,sha256" {
		t.Errorf("output = %s", got)
	}
	if q := mustParse(t, cliQueries[0]); !q.Properties {
		t.Error("include property: no properties")
	}
	// Repeated keys are kept: three $or groups, all of which must hold.
	if q := mustParse(t, cliQueries[5]); len(q.Criteria.Children) != 3 || q.Criteria.Children[0].Kind != Or {
		t.Errorf("repeated $or = %+v", q.Criteria.Children)
	}
}

func TestParseDefaults(t *testing.T) {
	q := mustParse(t, ` items.find ( ) `)
	if q.Criteria.Kind != And || len(q.Criteria.Children) != 0 || q.HasLimit || q.Properties {
		t.Errorf("empty = %+v", q)
	}
	if got := strings.Join(q.Output, ","); got != strings.Join(DefaultOutput, ",") {
		t.Errorf("default output = %s", got)
	}
	q = mustParse(t, `items.find({"name":"a"}).include("*")`)
	if !reflect.DeepEqual(q.Output, OutputFields) {
		t.Errorf("include * = %v", q.Output)
	}
	q = mustParse(t, `items.find({"name":"a"}).include("size")`)
	if got := strings.Join(q.Output, ","); got != "repo,path,name,size" {
		t.Errorf("include size = %s", got)
	}
	q = mustParse(t, `items.find({"size":{"$gt":10,"$lte":"20"},"created":{"$gte":"2026-01-02"},"@k":7})`)
	leaves := []string{}
	q.Criteria.Leaves(func(n *Node) { leaves = append(leaves, fmt.Sprintf("%s%s %s %v", n.Field, n.Property, n.Op, n.Value)) })
	if got := strings.Join(leaves, "; "); got != "size $gt 10; size $lte 20; created $gte 2026-01-02 00:00:00 +0000 UTC; k $eq 7" {
		t.Errorf("leaves = %s", got)
	}
}

func TestParseRefusals(t *testing.T) {
	deep := `{"name":"x"}`
	for range MaxDepth + 1 {
		deep = `{"$and":[` + deep + `]}`
	}
	many := strings.Repeat(`"name":"x",`, MaxCriteria) + `"name":"x"`
	props := strings.Repeat(`"@k":"x",`, MaxPropertyCriteria) + `"@k":"x"`
	for _, s := range []string{
		``, `items`, `items.find`, `items.find(`, `items.find({"name":"a"}`, `builds.find()`, `archive.entries.find()`,
		`items.find({"name":"a"}) x`, `items.find({"name":"a"}).transitive()`, `items.find().distinct(true)`,
		`items.find().limit(1).limit(2)`, `items.find().limit(-1)`, `items.find().limit(x)`, `items.find().offset(1e3)`,
		`items.find().nope()`, `items.find().include("depth")`, `items.find().include("@k")`,
		`items.find().include("archive.entry.name")`, `items.find().include(name)`, `items.find().include("bogus")`,
		`items.find().sort({"$asc":["property"]})`, `items.find().sort({"$asc":[]})`, `items.find().sort({"$up":["name"]})`,
		`items.find().sort({"$asc":["name","name"]})`, `items.find().sort({"$asc":["name"],"$desc":["size"]})`,
		`items.find([])`, `items.find("x")`, `items.find({"name":"a"} {})`, `items.find({"name":})`,
		`items.find({"bogus":"a"})`, `items.find({"artifact.module.build.name":"a"})`, `items.find({"$msp":[]})`,
		`items.find({"name":{"$msp":"a"}})`, `items.find({"created":{"$before":"1d"}})`, `items.find({"created":{"$last":"1d"}})`,
		`items.find({"@":"a"})`, `items.find({"@a*":"a"})`, `items.find({"name":{"$gt":"a"}})`,
		`items.find({"size":{"$match":"1*"}})`, `items.find({"size":"big"})`, `items.find({"size":-1})`,
		`items.find({"name":1})`, `items.find({"name":true})`, `items.find({"name":null})`, `items.find({"name":["a"]})`,
		`items.find({"name":{}})`, `items.find({"name":{"$eq":{"$eq":"a"}}})`, `items.find({"name":{"$bogus":"a"}})`,
		`items.find({"type":"dir"})`, `items.find({"type":{"$match":"f*"}})`, `items.find({"created":"yesterday"})`,
		`items.find({"$and":[]})`, `items.find({"$or":{}})`, `items.find({"$or":["a"]})`, `items.find({"$and":[[]]})`,
		"items.find({\"name\":\"\xff\"})",
		`items.find(` + deep + `)`, `items.find({` + many + `})`, `items.find({` + props + `})`,
		`items.find({"@` + strings.Repeat("k", 129) + `":"v"})`,
	} {
		if _, err := Parse(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("Parse(%s) = %v, want ErrInvalid", s, err)
		}
	}
}

func TestMatch(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"*", "", true}, {"*", ".", true}, {"?", ".", true}, {"a*b", "ab", true}, {"a*b", "axxb", true},
		{"a*b", "axxbc", false}, {"a?c", "abc", true}, {"a?c", "ac", false}, {"*.bin", "x/y.bin", true},
		{"a*b*c/dd", "aXbYc/dd", true}, {"a*b*c/dd", "aXbYc/ddd", false}, {"é?", "éé", true}, {"", "", true},
		{"", "a", false}, {"**a", "a", true},
	} {
		if got := Match(c.p, c.s); got != c.want {
			t.Errorf("Match(%q, %q) = %v", c.p, c.s, got)
		}
	}
}

func TestLikeEscape(t *testing.T) {
	if got := likeEscape(`a*b?c%d_e\f`); got != `a%b_c\%d\_e\\f` {
		t.Errorf("likeEscape = %s", got)
	}
}

func TestPathRange(t *testing.T) {
	leaf := func(f, op, v string) *Node { return &Node{Kind: Leaf, Field: f, Op: op, Value: v} }
	for _, c := range []struct {
		path, name *Node
		lo, hi     string
	}{
		{leaf("path", OpEq, "a/b"), nil, "a/b/", "a/b0"},
		{leaf("path", OpEq, "a/b"), leaf("name", OpEq, "x.bin"), "a/b/x.bin", "a/b/x.bio"},
		{leaf("path", OpEq, "a/b"), leaf("name", OpMatch, "x*.bin"), "a/b/x", "a/b/y"},
		{leaf("path", OpMatch, "a/b"), leaf("name", OpMatch, "*"), "a/b/", "a/b0"},
		{leaf("path", OpMatch, "a*b*c/dd"), leaf("name", OpMatch, "x*"), "a", "b"},
		{leaf("path", OpMatch, "*"), leaf("name", OpEq, "x"), "", beyond},
		{leaf("path", OpMatch, "?"), nil, "", beyond},
		{leaf("path", OpEq, "."), leaf("name", OpEq, "top.bin"), "top.bin", "top.bio"},
		{leaf("path", OpMatch, "."), leaf("name", OpMatch, "t*"), "t", "u"},
	} {
		lo, hi := pathRange(c.path, c.name)
		if lo != c.lo || hi != c.hi {
			t.Errorf("pathRange(%v, %v) = %q, %q; want %q, %q", c.path.Value, c.name, lo, hi[:min(len(hi), 8)], c.lo, c.hi[:min(len(c.hi), 8)])
		}
	}
}

func TestCompile(t *testing.T) {
	q := mustParse(t, `items.find({"path":{"$ne":"."},"$or":[{"$and":[{"repo":"r","path":{"$match":"a/*"},"name":{"$match":"*.bin"}}]}],"@k":{"$nmatch":"x%"},"type":"file","sha256":"ab","size":{"$gte":3}})`)
	q.Criteria.Leaves(func(n *Node) {
		if n.Field == "repo" {
			n.Repos = []int64{7}
		}
	})
	sql, args := Compile(q, 3, "$1")
	want := `(` + folderSQL + ` <> $3 AND (a.repository_id = ANY($1) AND a.path COLLATE "C" >= $4 AND a.path COLLATE "C" < $5 AND ` +
		`(a.repository_id = ANY($6::bigint[])) AND ` + folderSQL + ` LIKE $7 AND (` + nameSQL + ` LIKE $8 AND a.path LIKE $9)) AND ` +
		`NOT EXISTS (SELECT 1 FROM artifact_properties p WHERE p.artifact_id = a.id AND p.key = $10 AND p.value LIKE $11) AND ` +
		`$12::boolean AND a.blob_digest = $13 AND a.size >= $14)`
	if sql != want {
		t.Errorf("sql =\n%s\nwant\n%s", sql, want)
	}
	wantArgs := []any{".", "a/", "a0", []int64{7}, "a/%", "%.bin", "%%.bin", "k", `x\%`, true, "sha256:ab", int64(3)}
	if !reflect.DeepEqual(args, wantArgs) {
		t.Errorf("args = %#v", args)
	}
	// A name criterion also bounds the path's end, with the name's LIKE characters escaped when it is exact.
	_, args = Compile(mustParse(t, `items.find({"name":"a_b%\\.txt"})`), 3, "$1")
	if want := []any{`a_b%\.txt`, `%a\_b\%\\.txt`}; !reflect.DeepEqual(args, want) {
		t.Errorf("an exact name: args = %#v, want %#v", args, want)
	}
	if sql, args := Compile(mustParse(t, `items.find()`), 3, "$1"); sql != "TRUE" || len(args) != 0 {
		t.Errorf("empty = %s %v", sql, args)
	}
}

func TestTypeHolds(t *testing.T) {
	for v, want := range map[string][2]bool{"file": {true, false}, "any": {true, false}, "folder": {false, true}} {
		if eq, ne := TypeHolds(&Node{Op: OpEq, Value: v}), TypeHolds(&Node{Op: OpNe, Value: v}); eq != want[0] || ne != want[1] {
			t.Errorf("type %s: $eq %v, $ne %v", v, eq, ne)
		}
	}
}

// checkLimits checks that a parsed query keeps the bounds.
func checkLimits(q *Query) error {
	criteria, props := 0, 0
	q.Criteria.Leaves(func(n *Node) {
		criteria++
		if n.Property != "" {
			props++
		}
	})
	var depth func(n *Node) int
	depth = func(n *Node) int {
		d := 0
		for _, c := range n.Children {
			d = max(d, depth(c))
		}
		if n.Kind == Or {
			d++
		}
		return d
	}
	switch {
	case criteria > MaxCriteria:
		return fmt.Errorf("%d criteria", criteria)
	case props > MaxPropertyCriteria:
		return fmt.Errorf("%d property criteria", props)
	case depth(q.Criteria) > MaxDepth:
		return fmt.Errorf("depth %d", depth(q.Criteria))
	case len(q.Sort) > MaxSortFields:
		return fmt.Errorf("%d sort fields", len(q.Sort))
	}
	return nil
}

// replaceLiterals gives every leaf another value of the same kind.
func replaceLiterals(q *Query) {
	q.Criteria.Leaves(func(n *Node) {
		switch v := n.Value.(type) {
		case int64:
			n.Value = v + 1
		case time.Time:
			n.Value = v.Add(time.Hour)
		case string:
			if n.Field == "type" {
				n.Value = map[string]string{"file": "folder", "folder": "any", "any": "file"}[v]
			} else {
				n.Value = v + "*x%_\\/?" + v
			}
		}
		n.Repos = []int64{int64(len(n.Repos)) + 42}
	})
}

// FuzzAQL: parsing never panics; a query it accepts keeps every bound; and its SQL depends only on its shape:
// compiling it again with every value replaced gives the same SQL text, with other parameters.
func FuzzAQL(f *testing.F) {
	for _, s := range cliQueries {
		f.Add(s)
	}
	f.Add(`items.find({"size":{"$gt":10,"$lte":"20"},"created":{"$gte":"2026-01-02"},"@k":7,"type":{"$ne":"folder"}})`)
	f.Add(`items.find({"$or":[{"sha256":"ab"},{"actual_sha1":{"$match":"a*"}},{"path":".","name":"x"}]}).include("*")`)
	f.Fuzz(func(t *testing.T, s string) {
		q, err := Parse(s)
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("Parse(%q) = %v, not ErrInvalid", s, err)
			}
			return
		}
		if err := checkLimits(q); err != nil {
			t.Fatalf("Parse(%q) broke a bound: %v", s, err)
		}
		sql, args := Compile(q, 3, "$1")
		replaceLiterals(q)
		sql2, args2 := Compile(q, 3, "$1")
		if sql != sql2 || len(args) != len(args2) {
			t.Fatalf("Parse(%q): the SQL depends on a value:\n%s\n%s", s, sql, sql2)
		}
	})
}
