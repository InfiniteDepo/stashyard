// SPDX-License-Identifier: Apache-2.0

//go:build ha

// Package ha runs multi-node tests against the docker compose stack in deploy/compose (requirements §13 layer 7).
//
//	docker compose -f deploy/compose/docker-compose.yml up -d --build --wait
//	go test -tags ha -count=1 ./test/ha/...
package ha

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

var (
	lb      = env("STASHYARD_HA_LB", "http://127.0.0.1:8080")
	node1   = env("STASHYARD_HA_NODE1", "http://127.0.0.1:8081")
	node2   = env("STASHYARD_HA_NODE2", "http://127.0.0.1:8082")
	token   = env("STASHYARD_BOOTSTRAP_TOKEN", "local-dev-token")
	project = env("STASHYARD_HA_COMPOSE_PROJECT", "stashyard")
	// upstream is the fake upstream's control API from the test's side; nodes reach it as upstreamInternal.
	upstream         = env("STASHYARD_HA_UPSTREAM", "http://127.0.0.1:8090")
	upstreamInternal = env("STASHYARD_HA_UPSTREAM_INTERNAL", "http://fakeupstream:8080")
	admin            = map[string]string{"Authorization": "Bearer " + token}
)

func do(t *testing.T, method, url string, body io.Reader, hdr map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func unique(prefix string) string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%x", prefix, b)
}

func createRepo(t *testing.T, body string) {
	t.Helper()
	if code, b := do(t, "POST", lb+"/api/v1/repositories", strings.NewReader(body), admin); code != 201 {
		t.Fatalf("create repo: %d %s", code, b)
	}
}

func compose(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command("docker", append([]string{"compose", "-p", project}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker compose %v: %v\n%s", args, err, out)
	}
}

func waitReady(t *testing.T, url string) {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		res, err := http.Get(url + "/readyz")
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("%s did not become ready", url)
}

func TestReadAfterWriteAcrossNodes(t *testing.T) {
	repo := unique("raw")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true}`, repo))
	for i := range 25 {
		content := fmt.Appendf(nil, "content %d of %s", i, repo)
		path := fmt.Sprintf("/generic/%s/f/%d", repo, i)
		writer, reader := node1, node2
		if i%2 == 1 {
			writer, reader = node2, node1
		}
		if code, b := do(t, "PUT", writer+path, bytes.NewReader(content), admin); code != 201 {
			t.Fatalf("upload: %d %s", code, b)
		}
		if code, b := do(t, "GET", reader+path, nil, nil); code != 200 || !bytes.Equal(b, content) {
			t.Fatalf("read on the other node right after upload: %d %q", code, b)
		}
	}
}

// TestSingleFlightThroughTwoNodes: 10 clients through both nodes ask for one uncached upstream file at once; the
// upstream sees one request.
func TestSingleFlightThroughTwoNodes(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 1<<20)
	file := unique("big") + ".bin"
	if code, b := do(t, "PUT", upstream+"/_seed/"+file+"?delay=500ms", bytes.NewReader(payload), nil); code != 204 {
		t.Fatalf("seed upstream: %d %s", code, b)
	}
	repo := unique("sf")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"remote","anonymousRead":true,"remote":{"url":%q}}`, repo, upstreamInternal+"/files"))

	var wg sync.WaitGroup
	for i := range 10 {
		wg.Go(func() {
			node := node1
			if i%2 == 1 {
				node = node2
			}
			code, b := do(t, "GET", fmt.Sprintf("%s/generic/%s/%s", node, repo, file), nil, nil)
			if code != 200 || !bytes.Equal(b, payload) {
				t.Errorf("client %d: %d, %d bytes", i, code, len(b))
			}
		})
	}
	wg.Wait()
	if _, b := do(t, "GET", upstream+"/_hits/"+file, nil, nil); string(b) != "1" {
		t.Errorf("upstream contacted %s times, want 1", b)
	}
}

// TestNodeKilledMidUpload: killing the node that is receiving an upload leaves no artifact behind, and the other
// node keeps serving.
func TestNodeKilledMidUpload(t *testing.T) {
	repo := unique("kill")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true}`, repo))
	path := fmt.Sprintf("/generic/%s/half.bin", repo)

	pr, pw := io.Pipe()
	errc := make(chan error, 1)
	uploadCtx, cancelUpload := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelUpload()
	go func() {
		req, _ := http.NewRequestWithContext(uploadCtx, http.MethodPut, node1+path, pr)
		req.Header.Set("Authorization", "Bearer "+token)
		req.ContentLength = 64 << 20
		res, err := http.DefaultClient.Do(req)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode == http.StatusCreated {
				err = fmt.Errorf("upload unexpectedly succeeded")
			}
		}
		errc <- err
	}()
	chunk := make([]byte, 1<<20)
	for range 8 {
		if _, err := pw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	compose(t, "kill", "stashyard-1")
	_ = pw.CloseWithError(io.ErrUnexpectedEOF)
	if err := <-errc; err == nil {
		t.Error("client should see the upload fail")
	}

	if code, _ := do(t, "GET", node2+path, nil, nil); code != 404 {
		t.Errorf("half-written upload visible on node 2: %d", code)
	}
	// The load balancer routes around the dead node, for reads and writes.
	for i := range 6 {
		p := fmt.Sprintf("/generic/%s/while-down-%d", repo, i)
		if code, b := do(t, "PUT", lb+p, strings.NewReader("ok"), admin); code != 201 {
			t.Errorf("upload via LB with node 1 down: %d %s", code, b)
		}
	}

	compose(t, "start", "stashyard-1")
	waitReady(t, node1)
	if code, b := do(t, "GET", node1+fmt.Sprintf("/generic/%s/while-down-0", repo), nil, nil); code != 200 || string(b) != "ok" {
		t.Errorf("restarted node reads data written while it was down: %d %q", code, b)
	}
}

// TestCleanupRunsOncePerRepository: both nodes are asked to run the same repository's cleanup at the same time,
// repeatedly. Runs never overlap, so every artifact is deleted exactly once and no run fails.
func TestCleanupRunsOncePerRepository(t *testing.T) {
	repo := unique("cleanup")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local",
		"cleanup":{"default":{"action":"cleanup","keepLatest":1}}}`, repo))
	for i := range 20 {
		if code, b := do(t, "PUT", fmt.Sprintf("%s/generic/%s/builds/%02d.zip", lb, repo, i), strings.NewReader(fmt.Sprint(i)), admin); code != 201 {
			t.Fatalf("upload: %d %s", code, b)
		}
		time.Sleep(5 * time.Millisecond) // distinct upload times: the newest file is kept
	}
	var wg sync.WaitGroup
	for i := range 10 {
		node := []string{node1, node2}[i%2]
		wg.Go(func() {
			if code, b := do(t, "POST", node+"/api/v1/repositories/"+repo+"/cleanup/run", nil, admin); code != 202 {
				t.Errorf("run: %d %s", code, b)
			}
		})
	}
	wg.Wait()
	var runs struct {
		Runs []struct {
			State   string
			Trashed int
		}
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		code, b := do(t, "GET", lb+"/api/v1/repositories/"+repo+"/cleanup/runs?limit=100", nil, admin)
		if code != 200 {
			t.Fatalf("runs: %d %s", code, b)
		}
		_ = json.Unmarshal(b, &runs)
		busy := false
		for _, r := range runs.Runs {
			busy = busy || r.State == "running"
		}
		_, jb := do(t, "GET", lb+"/api/v1/repositories/"+repo+"/artifacts", nil, admin)
		if !busy && len(runs.Runs) > 0 && bytes.Count(jb, []byte(`"path"`)) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("cleanup did not settle: %+v %s", runs, jb)
		}
		time.Sleep(200 * time.Millisecond)
	}
	total := 0
	for _, r := range runs.Runs {
		if r.State != "succeeded" {
			t.Errorf("run %+v", r)
		}
		total += r.Trashed
	}
	if total != 19 {
		t.Errorf("trashed %d in %d runs, want 19", total, len(runs.Runs))
	}
	_, b := do(t, "GET", lb+"/api/v1/repositories/"+repo+"/trash?limit=1000", nil, admin)
	if n := bytes.Count(b, []byte(`"path"`)); n != 19 {
		t.Errorf("trash entries = %d", n)
	}
}
