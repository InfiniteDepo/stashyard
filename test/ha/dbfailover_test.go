// SPDX-License-Identifier: Apache-2.0

//go:build ha

package ha

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// psql runs statements, each in its own -c, on a database service of the stack and returns the output.
func psql(t *testing.T, service, database string, statements ...string) string {
	t.Helper()
	args := []string{"compose", "-p", project, "exec", "-T", service, "psql", "-U", "stashyard", "-d", database, "-XAtq",
		"-v", "ON_ERROR_STOP=1"}
	for _, s := range statements {
		args = append(args, "-c", s)
	}
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("psql on %s: %v\n%s", service, err, out)
	}
	return strings.TrimSpace(string(out))
}

// logsOf returns a service's log.
func logsOf(t *testing.T, service string) string {
	t.Helper()
	out, err := exec.Command("docker", "compose", "-p", project, "logs", "--no-color", "--no-log-prefix", service).CombinedOutput()
	if err != nil {
		t.Fatalf("logs of %s: %v\n%s", service, err, out)
	}
	return string(out)
}

// failoverOp is one client request during the failover.
type failoverOp struct {
	at  time.Time
	err string // "" if it succeeded
}

// TestDatabaseFailover: PostgreSQL fails over from the primary to its streaming standby while clients keep
// uploading through one node and reading back through the other (requirements §5, §13 layer 7). Needs the stack
// with the standby (test/ha/failover/docker-compose.failover.yml), so it runs only with STASHYARD_HA_FAILOVER set
// (CI's ha-failover job).
//
// The failover is the hard case for the nodes: the old primary is demoted but stays up. It stops accepting new
// sessions and turns read-only (default_transaction_read_only), as a failover manager fences it, while the nodes'
// sessions on it stay open; the standby is promoted; only then is the old primary killed. Checked:
//
//   - the service resumes within 30 seconds of the promotion, and after that no request fails;
//   - every upload that was acknowledged is readable through both nodes afterwards (no acknowledged write lost);
//   - no node ever sends a write to the standby before it is promoted;
//   - the notification listener follows the new primary (a change made on one node reaches the other's cache);
//   - single-flight remote downloads and advisory-lock jobs (cleanup) still run once.
func TestDatabaseFailover(t *testing.T) {
	if os.Getenv("STASHYARD_HA_FAILOVER") == "" {
		t.Skip("STASHYARD_HA_FAILOVER is not set (needs the stack with a standby: test/ha/failover)")
	}
	waitFor(t, 60*time.Second, "the standby to stream synchronously", func() bool {
		return psql(t, "postgres", "postgres", "SELECT sync_state from pg_stat_replication WHERE application_name = 'replica'") == "sync"
	})
	if got := psql(t, "postgres-replica", "postgres", "SELECT pg_is_in_recovery()"); got != "t" {
		t.Fatalf("postgres-replica is not a standby: %s", got)
	}
	waitReady(t, node1)
	waitReady(t, node2)

	repo := unique("fo")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true}`, repo))

	// Clients: client c uploads through one node and reads the file back through the other, until stopped.
	var (
		stop  atomic.Bool
		mu    sync.Mutex
		ops   []failoverOp
		acked = map[string]string{} // path -> content, for every upload a node acknowledged
		wg    sync.WaitGroup
	)
	client := &http.Client{Timeout: 10 * time.Second}
	call := func(method, url, body string) (int, string, error) {
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, _ := http.NewRequest(method, url, r)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		defer func() { _ = res.Body.Close() }()
		b, err := io.ReadAll(res.Body)
		return res.StatusCode, string(b), err
	}
	record := func(err string) {
		mu.Lock()
		ops = append(ops, failoverOp{at: time.Now(), err: err})
		mu.Unlock()
	}
	for c := range 4 {
		writer, reader := node1, node2
		if c%2 == 1 {
			writer, reader = node2, node1
		}
		wg.Go(func() {
			for i := 0; !stop.Load(); i++ {
				p := fmt.Sprintf("/generic/%s/c%d/%d.txt", repo, c, i)
				want := fmt.Sprint("client ", c, " file ", i)
				if code, b, err := call("PUT", writer+p, want); err != nil || code != http.StatusCreated {
					record(fmt.Sprintf("PUT %s%s: %d %v %.200s", writer, p, code, err, b))
					time.Sleep(100 * time.Millisecond)
					continue
				}
				mu.Lock()
				acked[p] = want
				mu.Unlock()
				record("")
				if code, b, err := call("GET", reader+p, ""); err != nil || code != http.StatusOK || b != want {
					record(fmt.Sprintf("GET %s%s right after its upload: %d %v %.200q", reader, p, code, err, b))
				} else {
					record("")
				}
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
	defer func() {
		stop.Store(true)
		wg.Wait()
	}()

	time.Sleep(3 * time.Second)
	fenced := time.Now()
	// Demote the primary: it refuses new sessions over the network (pg_hba.conf), and the open ones turn read-only
	// at their next statement. Neither is replicated: the standby is unchanged.
	compose(t, "exec", "-T", "postgres", "sh", "-c", `sed -i '1i host all all all reject' "$PGDATA/pg_hba.conf"`)
	psql(t, "postgres", "postgres", "ALTER SYSTEM SET default_transaction_read_only = on", "SELECT pg_reload_conf()")
	time.Sleep(4 * time.Second)

	// Promote the standby. It replays all it received first; with synchronous commit that is every acknowledged
	// change.
	standbyLog := logsOf(t, "postgres-replica")
	if got := psql(t, "postgres-replica", "postgres", "SELECT pg_promote()"); got != "t" {
		t.Fatalf("pg_promote: %s", got)
	}
	promoted := time.Now()

	// The service resumes: an upload and its read through the other node succeed again.
	const bound = 30 * time.Second
	var resumed time.Time
	waitFor(t, bound, "the service to resume after the promotion", func() bool {
		mu.Lock()
		defer mu.Unlock()
		for _, op := range ops {
			if op.at.After(promoted) && op.err == "" {
				resumed = op.at
				return true
			}
		}
		return false
	})
	// Then the old primary goes away for good.
	time.Sleep(5 * time.Second)
	compose(t, "kill", "postgres")
	killed := time.Now()
	time.Sleep(5 * time.Second)

	// A change made through node 1 now reaches node 2's repository cache through the listener on the new primary:
	// node 2 caches a repository allowing anonymous reads, node 1 forbids them, and node 2 must follow well within
	// the cache's 30-second life.
	probe := unique("foprobe")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true}`, probe))
	if code, b := do(t, "PUT", node1+"/generic/"+probe+"/f.txt", strings.NewReader("f"), admin); code != http.StatusCreated {
		t.Fatalf("upload to the probe: %d %s", code, b)
	}
	if code, _ := do(t, "GET", node2+"/generic/"+probe+"/f.txt", nil, nil); code != http.StatusOK {
		t.Fatalf("anonymous read before the change: %d", code)
	}
	cached := time.Now()
	upd := fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":false}`, probe)
	if code, b := do(t, "PUT", node1+"/api/v1/repositories/"+probe, strings.NewReader(upd), admin); code != http.StatusOK {
		t.Fatalf("update the repository: %d %s", code, b)
	}
	waitFor(t, 15*time.Second-time.Since(cached), "node 2 to see a change made on node 1 after the failover", func() bool {
		code, _ := do(t, "GET", node2+"/generic/"+probe+"/f.txt", nil, nil)
		return code == http.StatusUnauthorized
	})

	stop.Store(true)
	wg.Wait()

	// What the clients saw.
	var before, during, after, total int
	var afterErrs, duringErrs []string
	settled := resumed.Add(5 * time.Second)
	for _, op := range ops {
		total++
		switch {
		case op.err == "":
		case op.at.Before(fenced):
			before++
			afterErrs = append(afterErrs, "before the failover: "+op.err)
		case op.at.Before(settled):
			during++
			if len(duringErrs) < 5 {
				duringErrs = append(duringErrs, op.err)
			}
		default:
			after++
			afterErrs = append(afterErrs, op.err)
		}
	}
	t.Logf("%d requests; failed: %d before the failover, %d between the demotion and 5s after the service resumed, %d after",
		total, before, during, after)
	t.Logf("demotion to promotion %v; promotion to the first success %v; old primary killed %v after the promotion",
		promoted.Sub(fenced).Round(time.Millisecond), resumed.Sub(promoted).Round(time.Millisecond),
		killed.Sub(promoted).Round(time.Millisecond))
	for _, e := range duringErrs {
		t.Logf("during the failover (expected): %s", e)
	}
	for i, e := range afterErrs {
		if i == 20 {
			t.Errorf("... and %d more", len(afterErrs)-20)
			break
		}
		t.Errorf("unexpected failure: %s", e)
	}
	if total < 100 {
		t.Errorf("only %d requests", total)
	}

	// No acknowledged upload was lost: each is readable through both nodes.
	lost := 0
	for p, want := range acked {
		for _, node := range []string{node1, node2} {
			if code, b := do(t, "GET", node+p, nil, nil); code != http.StatusOK || string(b) != want {
				lost++
				if lost <= 10 {
					t.Errorf("acknowledged upload %s through %s: %d %q", p, node, code, b)
				}
			}
		}
	}
	t.Logf("%d acknowledged uploads, all checked through both nodes", len(acked))

	// No node ever sent a write to the standby: it would have refused it, and logged that.
	for line := range strings.SplitSeq(standbyLog, "\n") {
		if strings.Contains(line, "read-only transaction") {
			t.Errorf("a node wrote to the standby: %s", line)
		}
	}

	// Single-flight downloads and advisory-lock jobs on the new primary.
	t.Run("single-flight after the failover", checkSingleFlight)
	t.Run("cleanup runs once after the failover", checkCleanupRunsOnce)
}

// waitFor polls cond until it is true, failing the test after d.
func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", d.Round(time.Second), what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
