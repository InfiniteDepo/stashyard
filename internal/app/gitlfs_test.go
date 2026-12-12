// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/infinitedepo/stashyard/internal/config"
)

type lfsBatch struct {
	Transfer string `json:"transfer"`
	Objects  []struct {
		OID     string `json:"oid"`
		Size    int64  `json:"size"`
		Actions map[string]struct {
			Href string `json:"href"`
		} `json:"actions"`
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
	} `json:"objects"`
}

func lfsBatchBody(op string, objs map[string]int) string {
	var parts []string
	for oid, size := range objs {
		parts = append(parts, fmt.Sprintf(`{"oid":%q,"size":%d}`, oid, size))
	}
	return `{"operation":"` + op + `","transfers":["basic"],"objects":[` + strings.Join(parts, ",") + `]}`
}

// TestGitLFSRepository covers the batch API (uploads through signed URLs checked against the object's SHA-256 and
// size, downloads, missing objects), direct transfers with credentials, a virtual repository's union of its members,
// a remote (objects fetched once from the hosts its upstream names, only those allowed), and the locking API.
func TestGitLFSRepository(t *testing.T) {
	upObj := bytes.Repeat([]byte("upstream object "), 1000)
	badObj := []byte("not what the upstream promised")
	upOID, badOID, farOID := sum(upObj), sum([]byte("the promised content")), strings.Repeat("f", 64)
	// An object whose upstream answers with the size it was asked for, as Hugging Face's does.
	echoObj := []byte("an object of a size the upstream echoes")
	echoOID := sum(echoObj)
	var hits atomic.Int32
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/acme/model.git/info/lfs/objects/batch":
			var q struct {
				Operation string `json:"operation"`
				Objects   []struct {
					OID  string `json:"oid"`
					Size int    `json:"size"`
				} `json:"objects"`
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			var out []map[string]any
			for _, o := range q.Objects {
				var href string
				var size int
				switch o.OID {
				case upOID:
					href, size = up.URL+"/objects/up", len(upObj)
				case badOID:
					href, size = up.URL+"/objects/bad", len(badObj)
				case echoOID:
					href, size = up.URL+"/objects/echo", o.Size
				case farOID:
					href, size = "https://cdn.example.org/far", 10
				default:
					out = append(out, map[string]any{"oid": o.OID, "error": map[string]any{"code": 404, "message": "not found"}})
					continue
				}
				out = append(out, map[string]any{"oid": o.OID, "size": size, "actions": map[string]any{
					"download": map[string]any{"href": href, "header": map[string]string{"X-Ticket": "t1"}}}})
			}
			w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
			_ = json.NewEncoder(w).Encode(map[string]any{"transfer": "basic", "objects": out})
		case "/objects/up":
			if r.Header.Get("X-Ticket") != "t1" {
				http.Error(w, "no ticket", http.StatusForbidden)
				return
			}
			hits.Add(1)
			_, _ = w.Write(upObj)
		case "/objects/bad":
			_, _ = w.Write(badObj)
		case "/objects/echo":
			_, _ = w.Write(echoObj)
		case "/broken/info/lfs/objects/batch":
			http.Error(w, "down", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	n := cluster(t, 1)[0]
	u := n.url
	createRepo(t, u, `{"name":"lfs-local","format":"gitlfs","kind":"local"}`)
	createRepo(t, u, `{"name":"lfs-remote","format":"gitlfs","kind":"remote","remote":{"url":"`+up.URL+`/acme/model.git/info/lfs"}}`)
	createRepo(t, u, `{"name":"lfs","format":"gitlfs","kind":"virtual","virtual":{"members":["lfs-local","lfs-remote"],"defaultDeploy":"lfs-local"}}`)
	lfs := u + "/gitlfs/lfs"
	hdr := map[string]string{"Accept": "application/vnd.git-lfs+json", "Content-Type": "application/vnd.git-lfs+json"}
	with := func(m map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range hdr {
			out[k] = v
		}
		for k, v := range m {
			out[k] = v
		}
		return out
	}

	obj := bytes.Repeat([]byte("local object "), 500)
	oid := sum(obj)

	// Uploads need credentials, and the challenge says so as git lfs expects.
	r := mustDo(t, 401, "POST", lfs+"/objects/batch", lfsBatchBody("upload", map[string]int{oid: len(obj)}), hdr)
	if r.hdr.Get("LFS-Authenticate") == "" || !strings.Contains(string(r.body), `"message"`) {
		t.Errorf("401 without LFS-Authenticate or a message: %v %s", r.hdr, r.body)
	}
	var b lfsBatch
	mustDo(t, 200, "POST", lfs+"/info/lfs/objects/batch", lfsBatchBody("upload", map[string]int{oid: len(obj), "nothex": 1}),
		with(admin)).json(t, &b)
	if len(b.Objects) != 2 || b.Transfer != "basic" {
		t.Fatalf("batch = %+v", b)
	}
	var href string
	for _, o := range b.Objects {
		switch o.OID {
		case oid:
			href = o.Actions["upload"].Href
		case "nothex":
			if o.Error == nil || o.Error.Code != 422 {
				t.Errorf("an invalid object = %+v", o)
			}
		}
	}
	if href == "" {
		t.Fatalf("no upload action: %+v", b)
	}
	// The URL grants that upload alone: other content, or the URL for another object, is refused.
	mustDo(t, 400, "PUT", href, "other content", nil)
	mustDo(t, 401, "PUT", strings.Replace(href, oid, sum([]byte("x")), 1), "x", nil)
	mustDo(t, 401, "PUT", href+"x", string(obj), nil)
	mustDo(t, 200, "PUT", href, string(obj), nil)
	mustDo(t, 200, "PUT", href, string(obj), nil) // the same object again
	mustDo(t, 401, "PUT", lfs+"/objects/"+sum([]byte("y")), "y", nil)
	mustDo(t, 200, "PUT", lfs+"/objects/"+sum([]byte("y")), "y", admin) // direct, with credentials

	// The server has it now: a second upload batch gives no action.
	b = lfsBatch{}
	mustDo(t, 200, "POST", lfs+"/objects/batch", lfsBatchBody("upload", map[string]int{oid: len(obj)}), with(admin)).json(t, &b)
	if len(b.Objects) != 1 || len(b.Objects[0].Actions) != 0 {
		t.Errorf("a stored object's upload batch = %+v", b)
	}
	mustDo(t, 405, "POST", u+"/gitlfs/lfs-remote/objects/batch", lfsBatchBody("upload", map[string]int{oid: len(obj)}), with(admin))
	mustDo(t, 409, "POST", lfs+"/objects/batch", `{"operation":"download","objects":[],"hash_algo":"sha512"}`, with(admin))

	// Downloads: the local object, the upstream's (fetched once), one it does not have, one whose content is not what
	// it promised, and one on a host the remote does not allow.
	b = lfsBatch{}
	mustDo(t, 200, "POST", lfs+"/objects/batch", lfsBatchBody("download", map[string]int{oid: len(obj), upOID: len(upObj),
		strings.Repeat("0", 64): 3, badOID: len(badObj), farOID: 10}), with(admin)).json(t, &b)
	got := map[string]string{}
	for _, o := range b.Objects {
		switch {
		case o.Error != nil:
			got[o.OID] = fmt.Sprint(o.Error.Code)
		default:
			got[o.OID] = o.Actions["download"].Href
		}
	}
	if got[strings.Repeat("0", 64)] != "404" || got[farOID] != "404" || got[oid] == "" || got[upOID] == "" || got[badOID] == "" {
		t.Fatalf("download batch = %v", got)
	}
	if r := mustDo(t, 200, "GET", got[oid], "", nil); !bytes.Equal(r.body, obj) {
		t.Errorf("local object = %d bytes", len(r.body))
	}
	for range 2 {
		if r := mustDo(t, 200, "GET", got[upOID], "", nil); !bytes.Equal(r.body, upObj) {
			t.Errorf("upstream object = %d bytes", len(r.body))
		}
	}
	if hits.Load() != 1 {
		t.Errorf("upstream object fetched %d times, want 1", hits.Load())
	}
	mustDo(t, 502, "GET", got[badOID], "", nil)
	mustDo(t, 401, "GET", lfs+"/objects/"+oid, "", nil)
	if r := mustDo(t, 200, "GET", lfs+"/objects/"+upOID, "", admin); !bytes.Equal(r.body, upObj) {
		t.Errorf("direct download = %d bytes", len(r.body))
	}
	// A direct download names no size: the object is checked against its ID alone, not a size the upstream echoes.
	if r := mustDo(t, 200, "GET", u+"/gitlfs/lfs-remote/objects/"+echoOID, "", admin); !bytes.Equal(r.body, echoObj) {
		t.Errorf("direct download without a size = %q", r.body)
	}
	// An upstream that fails does not fail the batch: objects others have are served, the rest are 502 each.
	createRepo(t, u, `{"name":"lfs-broken","format":"gitlfs","kind":"remote","remote":{"url":"`+up.URL+`/broken/info/lfs"}}`)
	createRepo(t, u, `{"name":"lfs2","format":"gitlfs","kind":"virtual","virtual":{"members":["lfs-broken","lfs-local"]}}`)
	b = lfsBatch{}
	mustDo(t, 200, "POST", u+"/gitlfs/lfs2/objects/batch", lfsBatchBody("download", map[string]int{oid: len(obj), strings.Repeat("1", 64): 5}),
		with(admin)).json(t, &b)
	res := map[string]string{}
	for _, o := range b.Objects {
		if o.Error != nil {
			res[o.OID] = fmt.Sprint(o.Error.Code)
		} else {
			res[o.OID] = o.Actions["download"].Href
		}
	}
	if res[strings.Repeat("1", 64)] != "502" || !strings.Contains(res[oid], "/gitlfs/lfs2/objects/"+oid) {
		t.Errorf("batch with a failing upstream = %v", got)
	}
	if r := mustDo(t, 200, "GET", res[oid], "", nil); !bytes.Equal(r.body, obj) {
		t.Errorf("object through lfs2 = %d bytes", len(r.body))
	}

	// A reader limited to some objects gets the others refused one by one, in the batch as on the direct route.
	carol := map[string]string{"Authorization": "Bearer " + userKey(t, u, "lfscarol")}
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"lfs-carol","repositories":["lfs","lfs-local","lfs-remote"],
		"paths":["objects/`+oid[:2]+`/**"],"grants":[{"user":"lfscarol","actions":["read"]}]}`, admin)
	other := sum([]byte("y"))
	b = lfsBatch{}
	mustDo(t, 200, "POST", lfs+"/objects/batch", lfsBatchBody("download", map[string]int{oid: len(obj), other: 1}), with(carol)).json(t, &b)
	res = map[string]string{}
	for _, o := range b.Objects {
		if o.Error != nil {
			res[o.OID] = fmt.Sprint(o.Error.Code)
		} else {
			res[o.OID] = "ok"
		}
	}
	if oid[:2] != other[:2] && (res[oid] != "ok" || res[other] != "403") {
		t.Errorf("a path-limited reader's batch = %v", got)
	}
	mustDo(t, 403, "GET", lfs+"/objects/"+other, "", carol)

	// A download URL is for its object and its repository only.
	mustDo(t, 401, "GET", strings.Replace(got[oid], "/gitlfs/lfs/", "/gitlfs/lfs-local/", 1), "", nil)

	// Locks: on the virtual repository's deploy target; none on a remote.
	alice := map[string]string{"Authorization": "Bearer " + userKey(t, u, "lfsalice")}
	bob := map[string]string{"Authorization": "Bearer " + userKey(t, u, "lfsbob")}
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"lfs-dev","repositories":["lfs","lfs-local"],
		"grants":[{"user":"lfsalice","actions":["read","deploy"]},{"user":"lfsbob","actions":["read","deploy"]}]}`, admin)
	mustDo(t, 401, "POST", lfs+"/locks", `{"path":"a.bin"}`, hdr)
	var created struct {
		Lock struct {
			ID    string `json:"id"`
			Path  string `json:"path"`
			Owner struct {
				Name string `json:"name"`
			} `json:"owner"`
		} `json:"lock"`
	}
	mustDo(t, 201, "POST", lfs+"/locks", `{"path":"a.bin","ref":{"name":"refs/heads/main"}}`, with(alice)).json(t, &created)
	if created.Lock.Path != "a.bin" || created.Lock.Owner.Name != "lfsalice" || created.Lock.ID == "" {
		t.Fatalf("lock = %+v", created)
	}
	if r := mustDo(t, 409, "POST", lfs+"/locks", `{"path":"a.bin"}`, with(bob)); !strings.Contains(string(r.body), created.Lock.ID) {
		t.Errorf("409 without the lock: %s", r.body)
	}
	mustDo(t, 201, "POST", u+"/gitlfs/lfs-local/locks", `{"path":"dir/b.bin"}`, with(bob))
	mustDo(t, 501, "POST", u+"/gitlfs/lfs-remote/locks", `{"path":"a.bin"}`, with(admin))
	var list struct {
		Locks []struct {
			Path string `json:"path"`
		} `json:"locks"`
		Next string `json:"next_cursor"`
	}
	mustDo(t, 200, "GET", lfs+"/locks", "", alice).json(t, &list)
	if len(list.Locks) != 2 {
		t.Errorf("locks = %+v", list)
	}
	list.Locks = nil
	mustDo(t, 200, "GET", lfs+"/locks?limit=1", "", alice).json(t, &list)
	if len(list.Locks) != 1 || list.Next == "" {
		t.Errorf("first page = %+v", list)
	}
	first := list.Locks[0].Path
	cursor := list.Next
	list.Locks, list.Next = nil, ""
	mustDo(t, 200, "GET", lfs+"/locks?limit=1&cursor="+cursor, "", alice).json(t, &list)
	if len(list.Locks) != 1 || list.Locks[0].Path == first || list.Next != "" {
		t.Errorf("second page = %+v", list)
	}
	list.Locks = nil
	mustDo(t, 200, "GET", lfs+"/locks?path=dir/b.bin", "", alice).json(t, &list)
	if len(list.Locks) != 1 || list.Locks[0].Path != "dir/b.bin" {
		t.Errorf("locks of a path = %+v", list)
	}
	var verify struct {
		Ours   []struct{ Path string } `json:"ours"`
		Theirs []struct{ Path string } `json:"theirs"`
	}
	mustDo(t, 200, "POST", lfs+"/locks/verify", `{"ref":{"name":"refs/heads/main"}}`, with(alice)).json(t, &verify)
	if len(verify.Ours) != 1 || verify.Ours[0].Path != "a.bin" || len(verify.Theirs) != 1 || verify.Theirs[0].Path != "dir/b.bin" {
		t.Errorf("verify = %+v", verify)
	}
	// Another's lock needs force, and force needs the delete permission.
	mustDo(t, 403, "POST", lfs+"/locks/"+created.Lock.ID+"/unlock", `{}`, with(bob))
	mustDo(t, 403, "POST", lfs+"/locks/"+created.Lock.ID+"/unlock", `{"force":true}`, with(bob))
	mustDo(t, 200, "POST", lfs+"/locks/"+created.Lock.ID+"/unlock", `{"force":true}`, with(admin))
	mustDo(t, 404, "POST", lfs+"/locks/"+created.Lock.ID+"/unlock", `{}`, with(alice))
	mustDo(t, 201, "POST", lfs+"/locks", `{"path":"a.bin"}`, with(bob))

	// Locks are not objects: listings hide them, and cleanup keeps them.
	r = mustDo(t, 200, "GET", u+"/api/v1/repositories/lfs-local/tree?path=", "", admin)
	if strings.Contains(string(r.body), "_gitlfs") {
		t.Errorf("the tree shows locks: %s", r.body)
	}
}

// TestGitLFSRemoteLimits covers what a remote does not take from its upstream: an object over
// remote.maxLFSObjectSize, whether the upstream's batch answer says so or only its body shows it, and a batch answer
// whose size is not the one the client asked for.
func TestGitLFSRemoteLimits(t *testing.T) {
	const limit = 4 << 10
	big := bytes.Repeat([]byte("a body over the limit "), 1000) // > limit
	small := []byte("an object the upstream sizes otherwise")
	bigOID, smallOID := sum(big), sum(small)
	var downloads atomic.Int32
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/echo/info/lfs/objects/batch", "/true/info/lfs/objects/batch":
			var q struct {
				Objects []struct {
					OID  string `json:"oid"`
					Size int64  `json:"size"`
				} `json:"objects"`
			}
			_ = json.NewDecoder(r.Body).Decode(&q)
			var out []map[string]any
			for _, o := range q.Objects {
				body := map[string][]byte{bigOID: big, smallOID: small}[o.OID]
				size := int64(len(body))
				if strings.HasPrefix(r.URL.Path, "/echo/") {
					size = o.Size // as Hugging Face does: the size it was asked for
				}
				out = append(out, map[string]any{"oid": o.OID, "size": size, "actions": map[string]any{
					"download": map[string]any{"href": up.URL + "/objects/" + o.OID}}})
			}
			w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
			_ = json.NewEncoder(w).Encode(map[string]any{"transfer": "basic", "objects": out})
		case "/objects/" + bigOID:
			downloads.Add(1)
			// Chunked, so no Content-Length tells the size before the body does.
			for i := 0; i < len(big); i += 1000 {
				_, _ = w.Write(big[i:min(i+1000, len(big))])
				w.(http.Flusher).Flush()
			}
		case "/objects/" + smallOID:
			downloads.Add(1)
			_, _ = w.Write(small)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	u := clusterWith(t, 1, func(c *config.Config) { c.Remote.MaxLFSObjectSize = limit })[0].url
	createRepo(t, u, `{"name":"lfs-echo","format":"gitlfs","kind":"remote","remote":{"url":"`+up.URL+`/echo/info/lfs"}}`)
	createRepo(t, u, `{"name":"lfs-true","format":"gitlfs","kind":"remote","remote":{"url":"`+up.URL+`/true/info/lfs"}}`)

	// Without a size, the body is the only bound: it stops at the limit.
	mustDo(t, 502, "GET", u+"/gitlfs/lfs-echo/objects/"+bigOID, "", admin)
	// A size over the limit is refused before the download.
	before := downloads.Load()
	mustDo(t, 502, "GET", fmt.Sprintf("%s/gitlfs/lfs-true/objects/%s?size=%d", u, bigOID, len(big)), "", admin)
	if downloads.Load() != before {
		t.Error("an object over the limit was downloaded")
	}
	// The upstream's size must be the client's.
	before = downloads.Load()
	mustDo(t, 502, "GET", fmt.Sprintf("%s/gitlfs/lfs-true/objects/%s?size=%d", u, smallOID, len(small)-1), "", admin)
	if downloads.Load() != before {
		t.Error("an object the upstream sizes otherwise was downloaded")
	}
	// Under the limit, with the right size, the object is served.
	if r := mustDo(t, 200, "GET", fmt.Sprintf("%s/gitlfs/lfs-true/objects/%s?size=%d", u, smallOID, len(small)), "", admin); !bytes.Equal(r.body, small) {
		t.Errorf("object = %q", r.body)
	}
}

// userKey creates a user and returns an API key of theirs.
func userKey(t *testing.T, base, name string) string {
	t.Helper()
	mustDo(t, 201, "POST", base+"/api/v1/users", `{"username":"`+name+`","password":"`+userPW+`"}`, admin)
	return newKey(t, base, name)
}
