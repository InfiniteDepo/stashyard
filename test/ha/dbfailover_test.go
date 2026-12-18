// SPDX-License-Identifier: Apache-2.0

//go:build ha

package ha

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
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
// (CI's ha-failover job), to the kind of failover:
//
//   - fence: the hard case for the nodes. The old primary is demoted but stays up: it stops accepting new sessions
//     and turns read-only (default_transaction_read_only), as a failover manager fences it, while the nodes'
//     sessions on it stay open; the standby is promoted; only then is the old primary killed.
//   - crash: the primary is killed under load with no fence, then the standby is promoted.
//
// Checked:
//
//   - fence: reads of files stored before the failover never fail, through either node: the nodes' sessions on
//     the old primary stay open and serve them while no server takes writes (docs/ha.md, "Recovery targets"). In
//     a crash no node is connected to any server until the promotion, so reads are only reported;
//   - the service resumes within 30 seconds of the promotion, and after that no request fails; a client retries
//     a failed upload at the same path, so an upload whose commit went through unacknowledged must not then be
//     refused as a conflict;
//   - every upload that was acknowledged is readable through both nodes afterwards (no acknowledged write lost);
//   - in a repository without overwrites and one with them, every stored file has exactly one webhook delivery
//     and one queued export (events are recorded once, in the transaction of the change), and the repository's
//     usage, once folded, matches its files. How many retried uploads had been stored by their failed attempt
//     (an ambiguous commit) is logged;
//   - a slow single-flight remote download in flight across the failover serves every client, stores the file
//     once and asks the upstream at most twice;
//   - no node ever sends a write to the standby before it is promoted;
//   - the notification listener follows the new primary (a change made on one node reaches the other's cache);
//   - single-flight remote downloads and advisory-lock jobs (cleanup) still run once.
func TestDatabaseFailover(t *testing.T) {
	mode := os.Getenv("STASHYARD_HA_FAILOVER")
	switch mode {
	case "":
		t.Skip("STASHYARD_HA_FAILOVER is not set (needs the stack with a standby: test/ha/failover)")
	case "fence", "crash":
	default:
		t.Fatalf("STASHYARD_HA_FAILOVER=%q: want fence or crash", mode)
	}
	waitFor(t, 60*time.Second, "the standby to stream synchronously", func() bool {
		return psql(t, "postgres", "postgres", "SELECT sync_state from pg_stat_replication WHERE application_name = 'replica'") == "sync"
	})
	if got := psql(t, "postgres-replica", "postgres", "SELECT pg_is_in_recovery()"); got != "t" {
		t.Fatalf("postgres-replica is not a standby: %s", got)
	}
	waitReady(t, node1)
	waitReady(t, node2)

	// Uploads record a webhook delivery and a queued export in their transaction. Neither receiver is reachable,
	// so the rows stay to be counted.
	// Two repositories, one allowing overwrites: a retried upload whose first commit went through must record
	// nothing twice in either.
	repo, owRepo := unique("fo"), unique("foow")
	for _, r := range []struct {
		name      string
		overwrite bool
	}{{repo, false}, {owRepo, true}} {
		createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"local","anonymousRead":true,"local":{"allowOverwrite":%v,
			"exportTargets":[{"name":"mirror","type":"s3","bucket":"ha-export","region":"us-east-1","endpoint":%q,
			"credentials":{"accessKeyID":"AKIAEXAMPLE","secretAccessKey":"example-secret"}}]}}`, r.name, r.overwrite, upstreamInternal+"/s3"))
		hook := `{"url":"https://192.0.2.1/stashyard","events":["*"]}` // a documentation address: never delivered
		if code, b := do(t, "POST", lb+"/api/v1/repositories/"+r.name+"/webhooks", strings.NewReader(hook), admin); code != http.StatusCreated {
			t.Fatalf("create the webhook: %d %s", code, b)
		}
	}
	// A slow remote file, asked for just before the failover by clients of both nodes: one node fetches it under
	// the single-flight lock, the others wait for that lock, and the failover happens meanwhile.
	slow := unique("slow") + ".bin"
	slowPayload := bytes.Repeat([]byte("s"), 1<<20)
	if code, b := do(t, "PUT", upstream+"/_seed/"+slow+"?delay=8s", bytes.NewReader(slowPayload), nil); code != 204 {
		t.Fatalf("seed upstream: %d %s", code, b)
	}
	slowRepo := unique("foslow")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"generic","kind":"remote","anonymousRead":true,"remote":{"url":%q}}`,
		slowRepo, upstreamInternal+"/files"))

	// Clients: client c uploads through one node and reads the file back through the other, until stopped.
	var (
		stop  atomic.Bool
		mu    sync.Mutex
		ops   []failoverOp
		acked = map[string]string{} // path -> content, for every upload a node acknowledged
		// path -> when its last failed attempt ended, for every upload acknowledged after a failed attempt
		retried = map[string]time.Time{}
		wg      sync.WaitGroup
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
		into := []string{repo, owRepo}[c/2]
		wg.Go(func() {
			for i := 0; !stop.Load(); i++ {
				p := fmt.Sprintf("/generic/%s/c%d/%d.txt", into, c, i)
				want := fmt.Sprint("client ", c, " file ", i)
				// A failed upload is retried at the same path, as a client does: its commit may have gone through.
				var failed time.Time
				for !stop.Load() {
					code, b, err := call("PUT", writer+p, want)
					if err == nil && code == http.StatusCreated {
						break
					}
					failed = time.Now()
					record(fmt.Sprintf("PUT %s%s: %d %v %.200s", writer, p, code, err, b))
					time.Sleep(100 * time.Millisecond)
				}
				if stop.Load() {
					break
				}
				mu.Lock()
				acked[p] = want
				if !failed.IsZero() {
					retried[p] = failed
				}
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
	// Readers: files written before the failover, read through each node in turn, recorded on their own, so the
	// report says whether reads kept working while writes could not.
	const readable = 10
	for i := range readable {
		p := fmt.Sprintf("/generic/%s/read/%d.txt", repo, i)
		if code, b := do(t, "PUT", node1+p, strings.NewReader(fmt.Sprint("read ", i)), admin); code != http.StatusCreated {
			t.Fatalf("seed %s: %d %s", p, code, b)
		}
	}
	var reads []failoverOp
	for c := range 2 {
		node := []string{node1, node2}[c]
		wg.Go(func() {
			for i := 0; !stop.Load(); i++ {
				p := fmt.Sprintf("/generic/%s/read/%d.txt", repo, i%readable)
				// A read counts from when it began: one that hangs past the failover still falls in it.
				op := failoverOp{at: time.Now()}
				code, b, err := call("GET", node+p, "")
				if err != nil || code != http.StatusOK || b != fmt.Sprint("read ", i%readable) {
					op.err = fmt.Sprintf("GET %s%s: %d %v %.100q", node, p, code, err, b)
				}
				mu.Lock()
				reads = append(reads, op)
				mu.Unlock()
				time.Sleep(20 * time.Millisecond)
			}
		})
	}
	defer func() {
		stop.Store(true)
		wg.Wait()
	}()

	time.Sleep(2 * time.Second)
	slowResults := make(chan fetchResult, 4)
	for i := range 4 {
		node := []string{node1, node2}[i%2]
		go func() {
			req, _ := http.NewRequest(http.MethodGet, node+"/generic/"+slowRepo+"/"+slow, nil)
			res, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
			if err != nil {
				slowResults <- fetchResult{err: err}
				return
			}
			defer func() { _ = res.Body.Close() }()
			b, err := io.ReadAll(res.Body)
			slowResults <- fetchResult{res.StatusCode, b, err}
		}()
	}
	time.Sleep(time.Second)

	began := time.Now()
	var killed time.Time
	if mode == "crash" {
		compose(t, "kill", "postgres")
		killed = time.Now()
		time.Sleep(2 * time.Second)
	} else {
		// Demote the primary: it refuses new sessions over the network (pg_hba.conf), and the open ones turn
		// read-only at their next statement. Neither is replicated: the standby is unchanged.
		compose(t, "exec", "-T", "postgres", "sh", "-c", `sed -i '1i host all all all reject' "$PGDATA/pg_hba.conf"`)
		psql(t, "postgres", "postgres", "ALTER SYSTEM SET default_transaction_read_only = on", "SELECT pg_reload_conf()")
		time.Sleep(4 * time.Second)
	}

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
	if mode == "fence" {
		// Then the old primary goes away for good.
		time.Sleep(5 * time.Second)
		compose(t, "kill", "postgres")
		killed = time.Now()
	}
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
		case op.at.Before(began):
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
	t.Logf("%d requests; failed: %d before the failover, %d between its start and 5s after the service resumed, %d after",
		total, before, during, after)
	t.Logf("%s: failure to promotion %v; promotion to the first success %v; old primary killed %v after the promotion",
		mode, promoted.Sub(began).Round(time.Millisecond), resumed.Sub(promoted).Round(time.Millisecond),
		killed.Sub(promoted).Round(time.Millisecond))
	var readsDuring, readsFailed int
	var firstReadErr string
	var firstReadFail, lastReadFail time.Time
	for _, op := range reads {
		if op.at.Before(began) || op.at.After(settled) {
			continue
		}
		readsDuring++
		if op.err != "" {
			readsFailed++
			if firstReadErr == "" {
				firstReadErr, firstReadFail = op.err, op.at
			}
			lastReadFail = op.at
		}
	}
	report(t, "%s: writes resumed %v after the promotion (target 30s); reads of earlier files during the failover: "+
		"%d of %d failed", mode, resumed.Sub(promoted).Round(time.Millisecond), readsFailed, readsDuring)
	if firstReadErr != "" {
		t.Logf("reads failed from %v to %v after the failure (promotion at %v); the first: %s",
			firstReadFail.Sub(began).Round(time.Millisecond), lastReadFail.Sub(began).Round(time.Millisecond),
			promoted.Sub(began).Round(time.Millisecond), firstReadErr)
	}
	if readsDuring == 0 {
		t.Error("no read began during the failover: nothing measured")
	}
	if mode == "fence" && readsFailed > 0 {
		t.Errorf("%d reads of earlier files failed while the old primary was fenced, want none", readsFailed)
	}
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

	checkRecordedOnce(t, repo, acked)
	checkRecordedOnce(t, owRepo, acked)
	countAmbiguous(t, []string{repo, owRepo}, retried)
	checkSlowFetch(t, slowRepo, slow, slowPayload, slowResults)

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

// checkRecordedOnce checks, on the new primary, that every file stored in repo (every acknowledged upload among
// them) has exactly one webhook delivery and one queued export, and that the repository's usage matches its files
// once the usage deltas are folded.
func checkRecordedOnce(t *testing.T, repo string, acked map[string]string) {
	t.Helper()
	q := func(sql string) map[string]int {
		t.Helper()
		m := map[string]int{}
		out := psql(t, "postgres-replica", "stashyard", strings.ReplaceAll(sql, "$repo",
			"(SELECT id from repositories WHERE name = '"+repo+"')"))
		for line := range strings.SplitSeq(out, "\n") {
			if line == "" {
				continue
			}
			k, v, _ := strings.Cut(line, "|")
			var n int
			_, _ = fmt.Sscan(v, &n)
			m[k] = n
		}
		return m
	}
	files := q(`SELECT path, 1 from artifacts WHERE repository_id = $repo`)
	deliveries := q(`SELECT split_part(d.resource, ':', 3), count(*) from webhook_deliveries d
		JOIN webhooks w ON w.id = d.webhook_id WHERE w.repository_id = $repo GROUP BY 1`)
	exports := q(`SELECT path, count(*) from export_outbox WHERE repository_id = $repo AND op = 'put' GROUP BY path`)
	prefix := "/generic/" + repo + "/"
	inRepo := 0
	for p := range acked {
		rel, ok := strings.CutPrefix(p, prefix)
		if !ok {
			continue
		}
		inRepo++
		if files[rel] == 0 {
			t.Errorf("acknowledged upload %s is not stored", p)
		}
	}
	bad := 0
	for _, kind := range []struct {
		name string
		rows map[string]int
	}{{"webhook deliveries", deliveries}, {"queued exports", exports}} {
		for p := range files {
			if n := kind.rows[p]; n != 1 && bad < 10 {
				bad++
				t.Errorf("%s has %d %s, want 1", p, n, kind.name)
			}
		}
		for p, n := range kind.rows {
			if files[p] == 0 && bad < 10 {
				bad++
				t.Errorf("%d %s for %s, which is not stored", n, kind.name, p)
			}
		}
	}
	t.Logf("%s: %d files stored, %d acknowledged; %d with a webhook delivery, %d with a queued export",
		repo, len(files), inRepo, len(deliveries), len(exports))

	waitFor(t, 30*time.Second, "the usage deltas to be folded", func() bool {
		return psql(t, "postgres-replica", "stashyard", "SELECT count(*) from repository_usage_delta WHERE repository_id = "+
			"(SELECT id from repositories WHERE name = '"+repo+"')") == "0"
	})
	usage := psql(t, "postgres-replica", "stashyard", `SELECT u.artifacts || ' ' || u.bytes || ' ' || count(a.id) || ' ' ||
		coalesce(sum(a.size), 0) from repository_usage u LEFT JOIN artifacts a ON a.repository_id = u.repository_id
		WHERE u.repository_id = (SELECT id from repositories WHERE name = '`+repo+`') GROUP BY u.artifacts, u.bytes`)
	var ua, ub, na, nb int64
	if _, err := fmt.Sscan(usage, &ua, &ub, &na, &nb); err != nil || ua != na || ub != nb {
		t.Errorf("usage %d files, %d bytes; stored %d files, %d bytes (%v)", ua, ub, na, nb, err)
	}
}

// countAmbiguous logs how many uploads acknowledged after a failed attempt had in fact been stored by that attempt
// (a commit whose acknowledgement the failover lost): their webhook delivery, recorded in the upload's transaction,
// predates the end of the failed attempt. checkRecordedOnce has checked they were recorded once all the same.
func countAmbiguous(t *testing.T, repos []string, retried map[string]time.Time) {
	t.Helper()
	ambiguous := 0
	for _, repo := range repos {
		out := psql(t, "postgres-replica", "stashyard", `SELECT split_part(d.resource, ':', 3), extract(epoch from min(d.created_at))
			from webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id
			WHERE w.repository_id = (SELECT id from repositories WHERE name = '`+repo+`') GROUP BY 1`)
		for line := range strings.SplitSeq(out, "\n") {
			rel, epoch, _ := strings.Cut(line, "|")
			failed, ok := retried["/generic/"+repo+"/"+rel]
			var sec float64
			if _, err := fmt.Sscan(epoch, &sec); !ok || err != nil {
				continue
			}
			if time.Unix(0, int64(sec*1e9)).Before(failed) {
				ambiguous++
			}
		}
	}
	t.Logf("%d uploads retried after a failed attempt; %d of them had been stored by that attempt (an ambiguous commit), and were not recorded again",
		len(retried), ambiguous)
}

// fetchResult is what a client got.
type fetchResult struct {
	code int
	body []byte
	err  error
}

// checkSlowFetch checks a slow single-flight remote download that was in flight across the failover: no client
// was served other content, and the file is stored once and served by both nodes.
func checkSlowFetch(t *testing.T, repo, file string, payload []byte, results chan fetchResult) {
	t.Helper()
	served := 0
	for range cap(results) {
		r := <-results
		switch {
		case r.err == nil && r.code == http.StatusOK && bytes.Equal(r.body, payload):
			served++
		case r.err == nil && r.code == http.StatusOK:
			t.Errorf("slow download across the failover served %d bytes of other content", len(r.body))
		default: // failed during the failover: the client retries
			t.Logf("slow download failed during the failover: %d %v %.200s", r.code, r.err, r.body)
		}
	}
	for _, node := range []string{node1, node2} {
		if code, b := do(t, "GET", node+"/generic/"+repo+"/"+file, nil, nil); code != http.StatusOK || !bytes.Equal(b, payload) {
			t.Errorf("slow file through %s after the failover: %d, %d bytes", node, code, len(b))
		}
	}
	rows := psql(t, "postgres-replica", "stashyard", "SELECT count(*) from artifacts a JOIN repositories r ON r.id = a.repository_id "+
		"WHERE r.name = '"+repo+"' AND a.path = '"+file+"' AND a.size = "+fmt.Sprint(len(payload)))
	if rows != "1" {
		t.Errorf("slow file stored %s times, want 1", rows)
	}
	_, hits := do(t, "GET", upstream+"/_hits/"+file, nil, nil)
	t.Logf("slow download across the failover: %d of %d clients served, upstream asked %s times", served, cap(results), hits)
	// The flight interrupted by the failover flies again on the new primary: every client is served, and the
	// upstream is asked at most once more.
	if served != cap(results) {
		t.Errorf("slow download across the failover: %d of %d clients served", served, cap(results))
	}
	if n, _ := strconv.Atoi(string(hits)); n < 1 || n > 2 {
		t.Errorf("slow download across the failover: upstream asked %s times, want 1 or 2", hits)
	}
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
