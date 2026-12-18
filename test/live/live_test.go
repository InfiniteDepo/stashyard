// SPDX-License-Identifier: Apache-2.0

//go:build live

// Package live downloads real packages from the real public registries through the compose stack, with the real
// clients, and proves they are cached correctly (requirements §13, layer 6). A recording proxy sits between the
// nodes and the internet (test/live/proxy): it counts upstream requests and cuts upstreams off.
//
//	docker compose -f deploy/compose/docker-compose.yml -f test/live/docker-compose.live.yml up -d --build --wait
//	go test -tags live -count=1 -timeout 60m -v ./test/live/...
//
// STASHYARD_LIVE_SET=full runs every package in packages.json (nightly); the default runs those marked "pr".
// A pinned package's checksum ("sha1", "sha256", ... in packages.json) is what its files are compared with, except in
// the full set, which also asks the upstream and fails when it no longer publishes the pin (expectedSum). Refresh
// the pins, with no stack, with:
//
//	go test -tags live -count=1 -run TestPins ./test/live -update
//
// STASHYARD_LIVE_FORMATS limits the run to some formats (comma-separated: npm, pypi, maven, docker, and those the
// formats_*_test.go files register).
package live

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"regexp"
	"runtime"
	"slices"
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
	lb      = env("STASHYARD_LIVE_LB", "http://localhost:8080")
	nodes   = []string{env("STASHYARD_LIVE_NODE1", "http://127.0.0.1:8081"), env("STASHYARD_LIVE_NODE2", "http://127.0.0.1:8082")}
	proxy   = env("STASHYARD_LIVE_PROXY", "http://127.0.0.1:8091")
	token   = env("STASHYARD_BOOTSTRAP_TOKEN", "local-dev-token")
	set     = env("STASHYARD_LIVE_SET", "pr")
	formats = env("STASHYARD_LIVE_FORMATS", "npm,pypi,maven,docker,gradle,rubygems,go,nuget,cargo,helm,composer,conda,cran,pub,"+
		"apt,apk,rpm,terraform,conan,cocoapods,swift,huggingface,gitlfs,ansible,vagrant")
	run    = func() string { b := make([]byte, 3); _, _ = rand.Read(b); return hex.EncodeToString(b) }()
	admin  = map[string]string{"Authorization": "Bearer " + token}
	client = &http.Client{Timeout: 10 * time.Minute}
)

const (
	nodeImage   = "node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070"
	pythonImage = "python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7"
	mavenImage  = "maven:3-eclipse-temurin-21@sha256:cb4a3b073836d89b4d9d5589abac7d3d4bf1fc68fb748a8aae5c5b31ae877f9c" // 3-eclipse-temurin-21
	// advisoryWait bounds the wait for the advisory feeds' first import, which starts with the stack.
	advisoryWait = 20 * time.Minute
	// cacheTTL is the metadata TTL of the remotes the packages are installed through.
	cacheTTL = 3 * time.Second
)

type pkg struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Classifier string `json:"classifier"`
	// Upstream is the package's upstream, for formats whose packages come from more than one (Helm, Gradle).
	Upstream string `json:"upstream"`
	// Plugin is a Gradle plugin's ID, when the package is the plugin's implementation.
	Plugin string `json:"plugin"`
	// FileHosts are the remote's fileHosts, for upstreams that serve files from another host (Helm charts on GitHub).
	FileHosts []string `json:"fileHosts"`
	PR        bool     `json:"pr"`
	// SHA1, SHA256, SHA512, MD5 and H1 pin the checksum the format's verify compares, as the upstream publishes it
	// (a format pins one, its format.pin): outside the full set it is not asked again (expectedSum).
	SHA1   string `json:"sha1"`
	SHA256 string `json:"sha256"`
	SHA512 string `json:"sha512"`
	MD5    string `json:"md5"`
	H1     string `json:"h1"`
}

// sum returns p's pin of field (one of pinFields), "" when it has none.
func (p pkg) sum(field string) string {
	return map[string]string{"sha1": p.SHA1, "sha256": p.SHA256, "sha512": p.SHA512, "md5": p.MD5, "h1": p.H1}[field]
}

type vulnerable struct {
	Name    string `json:"name"`
	Blocked string `json:"blocked"`
	CVE     string `json:"cve"`
	Fixed   string `json:"fixed"`
	// Severities, when set, are the severities the repository blocks, for ecosystems whose advisories carry no
	// severity (CRAN); the default policy blocks critical and high.
	Severities []string `json:"severities"`
}

type packageList struct {
	Npm        []pkg                 `json:"npm"`
	PyPI       []pkg                 `json:"pypi"`
	Maven      []pkg                 `json:"maven"`
	Docker     []pkg                 `json:"docker"`
	Vulnerable map[string]vulnerable `json:"vulnerable"`
	// lists holds every format's packages by its key, for the formats registered in moreFormats.
	lists map[string][]pkg
}

// moreFormats are the formats defined in the formats_*_test.go files, by their key in packages.json.
var moreFormats = map[string]func() *format{}

// file is one downloaded file, as the client saw it.
type file struct {
	name                 string
	sha1, sha256, sha512 string
	// extra is a checksum of the format's own the client reported (Go's h1: hash, CRAN's MD5).
	extra string
}

// format is what the shared checks need to know about one package format.
type format struct {
	name string
	// repoFormat is the repository format, when it is not name (Gradle uses Maven repositories).
	repoFormat string
	// cut lists the upstream hosts (and their subdomains) cut off to prove a download comes from cache.
	cut []string
	// setup creates the run's remote repository for a package (docker has one per registry) and returns its name.
	remoteFor func(t *testing.T, p pkg) string
	// virtual is the run's virtual repository over every remote setup created.
	virtual func(t *testing.T) string
	// install installs p with the real client from a clean state through repository repo, and returns the files of p
	// itself that it downloaded.
	install func(t *testing.T, repo string, p pkg) []file
	// verify checks the files against the checksums the upstream publishes, fetched directly, or their pins.
	verify func(t *testing.T, p pkg, files []file)
	// pin is the packages.json field (one of pinFields) that pins the checksum verify compares, for the formats whose
	// upstream publishes one checksum per package (upstreamSum); "" for the others.
	pin string
	// upstreamSum fetches the checksum the upstream publishes for p's file, the one pin pins.
	upstreamSum func(t *testing.T, p pkg) string
	// fileURL returns the URL of p's main file in repo and the suffix of its upstream path, for single-flight.
	fileURL func(t *testing.T, repo string, p pkg) (string, string)
	// metadataURL returns the URL of p's mutable metadata in repo and the suffix of its upstream path; nil for a
	// format without any (Git LFS objects are content-addressed).
	metadataURL func(t *testing.T, repo string, p pkg) (string, string)
	// remoteJSON is the remote block for a new remote repository for p.
	remoteJSON func(p pkg) string
}

func loadPackages(t *testing.T) packageList {
	t.Helper()
	b, err := os.ReadFile("packages.json")
	if err != nil {
		t.Fatal(err)
	}
	var l packageList
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	l.lists = map[string][]pkg{}
	for name := range moreFormats {
		var list []pkg
		if raw[name] != nil {
			if err := json.Unmarshal(raw[name], &list); err != nil {
				t.Fatalf("packages.json %s: %v", name, err)
			}
		}
		l.lists[name] = list
	}
	return l
}

// check checks got, the checksum of p's file what, against p's pin or the upstream's (checkSum).
func (f *format) check(t *testing.T, p pkg, what, got string) {
	t.Helper()
	upstream := func() string {
		// Fetched once per run: verify runs for each install.
		return remember("sum|"+f.name+"|"+p.Upstream+"|"+p.Name+"@"+p.Version+"|"+p.Classifier, func() string { return f.upstreamSum(t, p) })
	}
	if err := checkSum(set == "full", f.pin, p.sum(f.pin), upstream, what, got); err != nil {
		t.Error(err)
	}
}

// kind is the format of f's repositories.
func (f *format) kind() string {
	if f.repoFormat != "" {
		return f.repoFormat
	}
	return f.name
}

func selected(list []pkg) []pkg {
	if set == "full" {
		return list
	}
	var out []pkg
	for _, p := range list {
		if p.PR {
			out = append(out, p)
		}
	}
	return out
}

// local reports whether u is Stashyard (the load balancer or a node) or the recording proxy's control API: what
// the test checks or drives, as opposed to a public upstream it asks directly for the checksums it compares against.
func local(u string) bool {
	pu, err := url.Parse(u)
	if err != nil {
		return false
	}
	for _, base := range append([]string{lb, proxy}, nodes...) {
		if bu, err := url.Parse(base); err == nil && strings.EqualFold(pu.Host, bu.Host) {
			return true
		}
	}
	return false
}

func newRequest(t *testing.T, method, u string, body io.Reader, hdr map[string]string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, u, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	return req
}

func readResponse(t *testing.T, method, u string, res *http.Response) (int, http.Header, []byte) {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("%s %s: %v", method, u, err)
	}
	return res.StatusCode, res.Header, b
}

// stashyardDo sends one request to Stashyard or the recording proxy's control API and never retries it: what
// Stashyard answers is what the test asserts. Requests to public upstreams go through upstreamDo.
func stashyardDo(t *testing.T, method, u string, body io.Reader, hdr map[string]string) (int, http.Header, []byte) {
	t.Helper()
	if !local(u) {
		t.Fatalf("stashyardDo %s: not Stashyard or the recording proxy; use upstreamDo for a public upstream", u)
	}
	res, err := client.Do(newRequest(t, method, u, body, hdr))
	if err != nil {
		t.Fatalf("%s %s: %v", method, u, err)
	}
	defer func() { _ = res.Body.Close() }()
	return readResponse(t, method, u, res)
}

// upstreamDo sends a request straight to a public upstream, retrying transient failures (upstreamRetrier) and
// logging each retry. It refuses Stashyard's URLs, so a request whose answer is asserted is never retried. These
// requests do not go through the recording proxy (its proxy port is not published; only its control API is), so
// the single-flight counts see only Stashyard's requests.
func upstreamDo(t *testing.T, method, u string, body io.Reader, hdr map[string]string) (int, http.Header, []byte) {
	t.Helper()
	res, err := upstreamResponse(t, method, u, body, hdr)
	if err != nil {
		t.Fatalf("%s %s: %v", method, u, err)
	}
	defer func() { _ = res.Body.Close() }()
	return readResponse(t, method, u, res)
}

// upstreamResponse is upstreamDo for a caller that streams the body, which it must close.
func upstreamResponse(t *testing.T, method, u string, body io.Reader, hdr map[string]string) (*http.Response, error) {
	t.Helper()
	if local(u) {
		t.Fatalf("upstreamDo %s: Stashyard's answers are asserted and never retried; use stashyardDo", u)
	}
	t.Logf("asking the upstream directly: %s %s", method, u)
	return upstreamRetrier{client: client, logf: t.Logf}.do(newRequest(t, method, u, body, hdr))
}

func decodeJSON(t *testing.T, u string, code int, b []byte, v any) {
	t.Helper()
	if code != 200 {
		t.Fatalf("GET %s: %d %.300s", u, code, b)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
}

// stashyardJSON gets JSON from Stashyard or the recording proxy, without retries (stashyardDo).
func stashyardJSON(t *testing.T, u string, hdr map[string]string, v any) {
	t.Helper()
	code, _, b := stashyardDo(t, "GET", u, nil, hdr)
	decodeJSON(t, u, code, b, v)
}

// upstreamJSON gets JSON straight from a public upstream, with retries (upstreamDo).
func upstreamJSON(t *testing.T, u string, hdr map[string]string, v any) {
	t.Helper()
	code, _, b := upstreamDo(t, "GET", u, nil, hdr)
	decodeJSON(t, u, code, b, v)
}

func createRepo(t *testing.T, body string) {
	t.Helper()
	if code, _, b := stashyardDo(t, "POST", lb+"/api/v1/repositories", strings.NewReader(body), admin); code != 201 {
		t.Fatalf("create repository %s: %d %s", body, code, b)
	}
}

// dockerTimeout bounds one docker command (a client container's whole run, an image pull): past it the command is
// killed, its container removed, and the test fails with what it printed, rather than the run hanging until go
// test's own timeout.
const dockerTimeout = 12 * time.Minute

// docker runs a container (or the docker CLI) and returns its standard output, within dockerTimeout. A container
// it runs gets a name, so that a run past the timeout is removed with it: killing the docker CLI alone leaves the
// container running.
func docker(t *testing.T, args ...string) string {
	t.Helper()
	name := ""
	if len(args) > 0 && args[0] == "run" {
		if i := slices.Index(args, "--name"); i >= 0 && i+1 < len(args) {
			name = args[i+1]
		} else {
			b := make([]byte, 4)
			_, _ = rand.Read(b)
			name = "stashyard-live-" + run + "-" + hex.EncodeToString(b)
			args = append([]string{"run", "--name", name}, args[1:]...)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), dockerTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// Output is copied from pipes: without WaitDelay, a process that inherited them would hold Wait after the kill.
	cmd.WaitDelay = 10 * time.Second
	err := cmd.Run()
	if ctx.Err() != nil && name != "" {
		_ = exec.Command("docker", "rm", "-f", name).Run() //nolint:gosec // G204: a name this test made
	}
	if err != nil {
		why := err.Error()
		if ctx.Err() != nil {
			why = fmt.Sprintf("no result within %v (%v)", dockerTimeout, err)
		}
		t.Fatalf("docker %s: %s\n%s\n%s", strings.Join(args[:min(len(args), 6)], " "), why, stdout.String(), stderr.String())
	}
	return stdout.String()
}

// Watchdog bounds: how long one live test or subtest may run before the run fails with every goroutine's stack.
// Each is several times what the step takes on a CI runner, and well under go test's -timeout for the whole run.
const (
	stepTimeout = 15 * time.Minute // a package's install, single-flight, metadata refresh, a plugin build
	// vulnerableTimeout allows for advisoryWait, the wait for the advisory feeds' first import.
	vulnerableTimeout = advisoryWait + 10*time.Minute
)

// watchdog fails the run if t is still running after d: it prints every goroutine's stack and panics, as go test's
// -timeout does, but within minutes of the step that hung rather than at the end of the whole run's budget.
func watchdog(t *testing.T, d time.Duration) {
	t.Helper()
	name := t.Name()
	timer := time.AfterFunc(d, func() {
		buf := make([]byte, 16<<20)
		buf = buf[:runtime.Stack(buf, true)]
		fmt.Fprintf(os.Stderr, "\n%s is still running after %v; every goroutine:\n\n%s\n", name, d, buf)
		panic(fmt.Sprintf("%s is still running after %v", name, d))
	})
	t.Cleanup(func() { timer.Stop() })
}

// sums is the shell snippet that prints "FILE <sha1> <sha256> <sha512> <name>" for each path given.
const sums = `sums() { for f in "$@"; do echo "FILE $(sha1sum "$f" | cut -d" " -f1) $(sha256sum "$f" | cut -d" " -f1) $(sha512sum "$f" | cut -d" " -f1) $(basename "$f")"; done; }
`

func parseFiles(t *testing.T, out string) []file {
	t.Helper()
	var files []file
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 5 && f[0] == "FILE" {
			files = append(files, file{sha1: f[1], sha256: f[2], sha512: f[3], name: f[4]})
		}
	}
	if len(files) == 0 {
		t.Fatalf("the client reported no files:\n%s", out)
	}
	return files
}

// proxy log

type logEntry struct {
	Seq      int64     `json:"seq"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Method   string    `json:"method"`
	Host     string    `json:"host"`
	Path     string    `json:"path"`
	Status   int       `json:"status"`
	Cut      bool      `json:"cut"`
	Error    string    `json:"error"`
	Length   int64     `json:"length"`
	Bytes    int64     `json:"bytes"`
	Complete bool      `json:"complete"`
	Shielded int       `json:"shielded"`
}

// failed reports why a forwarded request did not deliver a whole response, or "": an error (such as Stashyard
// cancelling it at its upstream timeout), an error status, or a body that ended short (a stall Stashyard aborted
// to resume with a Range request).
func (e logEntry) failed() string {
	switch {
	case e.Error != "":
		return fmt.Sprintf("HTTP %d, %s", e.Status, e.Error)
	case e.Status == 429 || e.Status >= 500:
		return fmt.Sprintf("HTTP %d", e.Status)
	case e.Method == http.MethodHead || e.Status < 200 || e.Status > 299:
		return ""
	case !e.Complete || (e.Length >= 0 && e.Bytes < e.Length):
		return fmt.Sprintf("HTTP %d, body ended after %d of %d bytes", e.Status, e.Bytes, e.Length)
	}
	return ""
}

func (e logEntry) String() string {
	return fmt.Sprintf("#%d %s %s%s %d, %s to %s, %d/%d bytes, complete=%t, error=%q, shielded=%d", e.Seq, e.Method, e.Host,
		e.Path, e.Status, e.Start.Format(time.RFC3339Nano), e.End.Format(time.RFC3339Nano), e.Bytes, e.Length, e.Complete,
		e.Error, e.Shielded)
}

func proxyLog(t *testing.T, since int64) []logEntry {
	t.Helper()
	var out []logEntry
	stashyardJSON(t, fmt.Sprintf("%s/log?since=%d", proxy, since), nil, &out)
	return out
}

func proxySeq(t *testing.T) int64 {
	t.Helper()
	l := proxyLog(t, 0)
	if len(l) == 0 {
		return 0
	}
	return l[len(l)-1].Seq
}

// upstreamHits counts the requests forwarded upstream since seq whose path ends with suffix (HEAD too: registries
// revalidate tags with it).
func upstreamHits(t *testing.T, since int64, suffix string) int {
	t.Helper()
	return len(upstreamRequests(t, since, suffix))
}

// upstreamRequests returns the requests upstreamHits counts, in the order they started.
func upstreamRequests(t *testing.T, since int64, suffix string) []logEntry {
	t.Helper()
	var out []logEntry
	for _, e := range proxyLog(t, since) {
		if (e.Method == http.MethodGet || e.Method == http.MethodHead) && !e.Cut && strings.HasSuffix(e.Path, suffix) {
			out = append(out, e)
		}
	}
	slices.SortStableFunc(out, func(a, b logEntry) int { return a.Start.Compare(b.Start) })
	return out
}

// retryGrace allows for the proxy noticing that Stashyard dropped a request a little after Stashyard sent its retry.
const retryGrace = time.Second

// minRetryGap is Stashyard's shortest backoff before a retry (internal/remote's backoff): a retry starts at least
// this long after the attempt it repeats did, which a duplicate fetch started alongside it does not.
const minRetryGap = 250 * time.Millisecond

// upstreamOnce checks that the upstream was asked for suffix once since seq (see singleFetch), and logs the retries
// it allowed.
func upstreamOnce(t *testing.T, since int64, suffix, what string) {
	t.Helper()
	reqs := upstreamRequests(t, since, suffix)
	retries, err := singleFetch(reqs)
	for _, r := range retries {
		t.Logf("upstream asked again for %s after a failed attempt, a retry: %s", suffix, r)
	}
	if err != nil {
		for _, e := range reqs {
			t.Logf("upstream request: %v", e)
		}
		t.Errorf("%s%s: %v", suffix, what, err)
	}
}

// singleFetch checks requests for one file, in the order they started, for one fetch from the upstream. Further
// requests are Stashyard's retries, and allowed, only if each follows a request that failed (an error, an error
// status or a short body; see logEntry.failed), had ended when it started (within retryGrace) and started at least
// minRetryGap before it. Two requests with no failure between them, or two that start together (one cancelled),
// mean two fetches of one file: the single-flight violation it reports.
func singleFetch(reqs []logEntry) (retries []string, err error) {
	if len(reqs) == 0 {
		return nil, errors.New("upstream asked 0 times, want 1")
	}
	for i := 1; i < len(reqs); i++ {
		prev, cur := reqs[i-1], reqs[i]
		why := prev.failed()
		var not string
		switch {
		case why == "":
			not = "had not failed"
		case prev.End.IsZero() || prev.End.After(cur.Start.Add(retryGrace)):
			not = "had not ended"
		case cur.Start.Sub(prev.Start) < minRetryGap:
			not = fmt.Sprintf("had started only %v before", cur.Start.Sub(prev.Start))
		}
		if not != "" {
			return retries, fmt.Errorf("upstream asked %d times, want 1: request #%d started while #%d %s",
				len(reqs), cur.Seq, prev.Seq, not)
		}
		retries = append(retries, fmt.Sprintf("#%d after #%d (%s)", cur.Seq, prev.Seq, why))
	}
	return retries, nil
}

// shield turns the proxy's shield against upstream rate limits on or off (POST /shield).
func shield(t *testing.T, on bool) {
	t.Helper()
	v := "0"
	if on {
		v = "1"
	}
	if code, _, b := stashyardDo(t, "POST", proxy+"/shield?on="+v, nil, nil); code != 204 {
		t.Fatalf("shield: %d %s", code, b)
	}
}

func cut(t *testing.T, hosts []string) {
	t.Helper()
	if code, _, b := stashyardDo(t, "POST", proxy+"/cut?hosts="+url.QueryEscape(strings.Join(hosts, ",")), nil, nil); code != 204 {
		t.Fatalf("cut: %d %s", code, b)
	}
}

// TestLive runs every check for each format.
func TestLive(t *testing.T) {
	if code, _, _ := stashyardDo(t, "GET", proxy+"/healthz", nil, nil); code != 200 {
		t.Fatal("the recording proxy is not running: start the stack with test/live/docker-compose.live.yml")
	}
	l := loadPackages(t)
	all := allFormats(t, l)
	for name := range strings.SplitSeq(formats, ",") {
		e, ok := all[name]
		if !ok {
			t.Fatalf("unknown format %q", name)
		}
		t.Run(name, func(t *testing.T) {
			pkgs := selected(e.pkgs)
			if len(pkgs) == 0 {
				t.Skip("no packages in this set")
			}
			// Single-flight first, while the first package is in no cache.
			t.Run("single-flight", func(t *testing.T) { watchdog(t, stepTimeout); singleFlight(t, e.f, pkgs[0]) })
			for _, p := range pkgs {
				t.Run(p.Name+"@"+p.Version, func(t *testing.T) { watchdog(t, stepTimeout); installAndCache(t, e.f, p) })
			}
			if e.f.metadataURL != nil {
				t.Run("metadata-refresh", func(t *testing.T) { watchdog(t, stepTimeout); metadataRefresh(t, e.f, pkgs[0]) })
			}
			if v, ok := l.Vulnerable[name]; ok {
				t.Run("vulnerable", func(t *testing.T) { watchdog(t, vulnerableTimeout); vulnerableBlocked(t, e.f, v) })
			}
		})
	}
}

// formatPkgs is a format and its packages in packages.json.
type formatPkgs struct {
	f    *format
	pkgs []pkg
}

// allFormats returns every format and its packages, by its key in packages.json.
func allFormats(t *testing.T, l packageList) map[string]formatPkgs {
	t.Helper()
	all := map[string]formatPkgs{
		"npm":    {npmFormat(), l.Npm},
		"pypi":   {pypiFormat(), l.PyPI},
		"maven":  {mavenFormat(), l.Maven},
		"docker": {dockerFormat(), l.Docker},
	}
	for name, e := range formatsB(t) {
		all[name] = e
	}
	for name, mk := range moreFormats {
		all[name] = formatPkgs{mk(), l.lists[name]}
	}
	return all
}

// installAndCache installs p through a remote and a virtual repository, checks the files against the upstream's
// checksums and the stored artifacts, then installs again from a clean client with the upstream cut off.
func installAndCache(t *testing.T, f *format, p pkg) {
	remote := f.remoteFor(t, p)
	virtual := f.virtual(t)
	first := proxySeq(t)
	files := f.install(t, remote, p)
	if pinned(p) {
		// Nothing of this run has the image yet, so its manifest came from the upstream.
		if n := upstreamHits(t, first, "/manifests/"+p.Version); n == 0 {
			t.Errorf("%s@%s: the first pull did not fetch the manifest upstream", p.Name, p.Version)
		}
	}
	f.verify(t, p, files)
	stored := artifacts(t, remote)
	for _, fl := range files {
		if !stored[fl.sha256] {
			t.Errorf("%s (sha256 %s) is not stored as an artifact of %s", fl.name, fl.sha256, remote)
		}
	}
	vfiles := f.install(t, virtual, p)
	f.verify(t, p, vfiles)

	// The package's mutable metadata is cached too (pinned Maven installs never ask for maven-metadata.xml).
	for _, repo := range []string{remote, virtual} {
		if f.metadataURL == nil {
			break
		}
		u, _ := f.metadataURL(t, repo, p)
		if code, _, body := stashyardDo(t, "GET", lb+u, nil, acceptFor(f)); code != 200 {
			t.Fatalf("metadata %s: %d %.200s", u, code, body)
		}
	}
	// Past the remotes' metadata TTL, so the nodes try the upstream and must fall back to their cache.
	time.Sleep(cacheTTL + time.Second)
	since := proxySeq(t)
	cut(t, f.cut)
	defer cut(t, nil)
	for _, repo := range []string{remote, virtual} {
		again := f.install(t, repo, p)
		f.verify(t, p, again)
		if f.metadataURL == nil {
			continue
		}
		u, _ := f.metadataURL(t, repo, p)
		if code, _, body := stashyardDo(t, "GET", lb+u, nil, acceptFor(f)); code != 200 {
			t.Errorf("metadata %s with the upstream cut off: %d %.200s", u, code, body)
		}
	}
	refused := map[string]int{}
	for _, e := range proxyLog(t, since) {
		if e.Cut {
			refused[e.Host]++
		}
	}
	// The remotes tried to revalidate expired metadata, and the cache answered instead.
	t.Logf("upstream requests refused while cut off: %v", refused)
	switch {
	case pinned(p):
		// An image pinned by digest has no mutable metadata: the cache answers without asking its registry at all.
		// (The virtual repository's other members, which do not have the image, still ask theirs.)
		if host, _ := splitImage(p.Name); refused[host] != 0 {
			t.Errorf("%s@%s: %s was asked %d times while cut off: not served entirely from cache", p.Name, p.Version, host, refused[host])
		}
	case len(refused) == 0 && f.metadataURL != nil:
		t.Errorf("no upstream request was refused while cut off: the stale-cache fallback was not exercised")
	}
}

// pinned reports whether p is an image pinned by digest rather than by tag.
func pinned(p pkg) bool { return strings.HasPrefix(p.Version, "sha256:") }

// acceptFor is the Accept header for f's metadata requests (image manifests need theirs).
func acceptFor(f *format) map[string]string {
	if f.name == "docker" {
		return map[string]string{"Accept": strings.Join(manifestTypes, ", ")}
	}
	return nil
}

// artifacts returns the sha256 digests of every artifact stored in repo.
func artifacts(t *testing.T, repo string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	after := ""
	for {
		var page struct {
			Artifacts []struct {
				Path   string `json:"path"`
				Digest string `json:"digest"`
			} `json:"artifacts"`
			Next string `json:"next"`
		}
		stashyardJSON(t, lb+"/api/v1/repositories/"+repo+"/artifacts?limit=1000&after="+url.QueryEscape(after), admin, &page)
		for _, a := range page.Artifacts {
			out[strings.TrimPrefix(a.Digest, "sha256:")] = true
		}
		if page.Next == "" {
			return out
		}
		after = page.Next
	}
}

// singleFlight: 10 clients ask two nodes at once for a file no node has cached; the upstream is asked once (and
// again only to retry a failed attempt).
func singleFlight(t *testing.T, f *format, p pkg) {
	repo := "sf-" + f.name + "-" + run
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":%q,"kind":"remote","anonymousRead":true,"remote":%s,
		"vulnerabilities":{"mode":"report-only"}}`, repo, f.kind(), f.remoteJSON(p)))
	u, suffix := f.fileURL(t, repo, p)
	// What is checked is what the nodes send the upstream, not the upstream's rate limits: while the clients run,
	// the proxy retries an upstream's 429 or 503 itself, after its Retry-After (see test/live/proxy), so the nodes
	// see an upstream that does not rate limit. internal/remote's ratelimit_test.go covers their handling of one.
	shield(t, true)
	defer shield(t, false)
	since := proxySeq(t)
	var wg sync.WaitGroup
	sums := make([][32]byte, 10)
	for i := range 10 {
		wg.Go(func() {
			code, _, b := stashyardDo(t, "GET", nodes[i%2]+u, nil, nil)
			if code != 200 {
				t.Errorf("client %d: %d %.200s", i, code, b)
			}
			sums[i] = sha256.Sum256(b)
		})
	}
	wg.Wait()
	for i := range sums {
		if sums[i] != sums[0] {
			t.Errorf("client %d got different bytes", i)
		}
	}
	upstreamOnce(t, since, suffix, "")
}

// metadataRefresh: within the metadata TTL the upstream is not asked again; after it, it is.
func metadataRefresh(t *testing.T, f *format, p pkg) {
	repo := "ttl-" + f.name + "-" + run
	remote := strings.TrimSuffix(f.remoteJSON(p), "}") + `,"metadataTTL":"3s"}`
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":%q,"kind":"remote","anonymousRead":true,"remote":%s,
		"vulnerabilities":{"mode":"report-only"}}`, repo, f.kind(), remote))
	u, suffix := f.metadataURL(t, repo, p)
	hdr := acceptFor(f)
	since := proxySeq(t)
	for range 2 {
		if code, _, b := stashyardDo(t, "GET", lb+u, nil, hdr); code != 200 {
			t.Fatalf("metadata: %d %.200s", code, b)
		}
	}
	upstreamOnce(t, since, suffix, " within the TTL")
	if t.Failed() {
		t.FailNow()
	}
	time.Sleep(4 * time.Second)
	deadline := time.Now().Add(15 * time.Second)
	for {
		if code, _, b := stashyardDo(t, "GET", lb+u, nil, hdr); code != 200 {
			t.Fatalf("metadata after the TTL: %d %.200s", code, b)
		}
		if upstreamHits(t, since, suffix) >= 2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("metadata %s was not refreshed from the upstream after its TTL", suffix)
		}
		time.Sleep(time.Second)
	}
}

// vulnerableBlocked: a known-vulnerable version is refused with a 403 naming the CVE, once the advisory feeds are
// imported; the fixed version is served.
func vulnerableBlocked(t *testing.T, f *format, v vulnerable) {
	repo := "gate-" + f.name + "-" + run
	p := pkg{Name: v.Name, Version: v.Blocked}
	policy := ""
	if len(v.Severities) > 0 {
		b, _ := json.Marshal(v.Severities)
		policy = fmt.Sprintf(`,"vulnerabilities":{"mode":"block","severities":%s}`, b)
	}
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":%q,"kind":"remote","anonymousRead":true,"remote":%s%s}`,
		repo, f.kind(), f.remoteJSON(p), policy))
	u, _ := f.fileURL(t, repo, p)
	deadline := time.Now().Add(advisoryWait)
	for {
		code, _, b := stashyardDo(t, "GET", lb+u, nil, nil)
		if code == 403 {
			if !strings.Contains(string(b), v.CVE) {
				t.Errorf("403 does not name %s: %s", v.CVE, b)
			}
			break
		}
		if code != 200 && code != 503 {
			t.Fatalf("%s@%s: %d %.300s", v.Name, v.Blocked, code, b)
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s@%s still served after %v: are the advisory feeds importing?", v.Name, v.Blocked, advisoryWait)
		}
		time.Sleep(15 * time.Second)
	}
	fixed, _ := f.fileURL(t, repo, pkg{Name: v.Name, Version: v.Fixed})
	if code, _, b := stashyardDo(t, "GET", lb+fixed, nil, nil); code != 200 {
		t.Errorf("fixed version %s@%s: %d %.300s (a new advisory? pick a newer fixed version in packages.json)", v.Name, v.Fixed, code, b)
	}
}

// remotes and virtual repositories, one set per format and run

type repos struct {
	mu      sync.Mutex
	remotes []string
	virtual string
}

func (r *repos) add(t *testing.T, name, format, remoteJSON string) string {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if slices.Contains(r.remotes, name) {
		return name
	}
	// The client installs bring dependencies with advisories of their own: report them, the gate is checked
	// separately.
	// A short metadata TTL, so the cut-off reinstall needs the stale-cache fallback.
	remoteJSON = strings.TrimSuffix(remoteJSON, "}") + fmt.Sprintf(`,"metadataTTL":%q}`, cacheTTL.String())
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":%q,"kind":"remote","anonymousRead":true,"remote":%s,
		"vulnerabilities":{"mode":"report-only"}}`, name, format, remoteJSON))
	r.remotes = append(r.remotes, name)
	if r.virtual != "" {
		b, _ := json.Marshal(r.remotes)
		body := fmt.Sprintf(`{"name":%q,"format":%q,"kind":"virtual","anonymousRead":true,"virtual":{"members":%s},
			"vulnerabilities":{"mode":"report-only"}}`, r.virtual, format, b)
		if code, _, rb := stashyardDo(t, "PUT", lb+"/api/v1/repositories/"+r.virtual, strings.NewReader(body), admin); code != 200 {
			t.Fatalf("update virtual repository: %d %s", code, rb)
		}
	}
	return name
}

func (r *repos) virtualRepo(t *testing.T, name, format string) string {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.virtual == "" {
		b, _ := json.Marshal(r.remotes)
		createRepo(t, fmt.Sprintf(`{"name":%q,"format":%q,"kind":"virtual","anonymousRead":true,"virtual":{"members":%s},
			"vulnerabilities":{"mode":"report-only"}}`, name, format, b))
		r.virtual = name
	}
	return r.virtual
}

// npm

func npmFormat() *format {
	rs := &repos{}
	f := &format{name: "npm", cut: []string{"registry.npmjs.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://registry.npmjs.org"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "npm-remote-"+run, "npm", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "npm-"+run, "npm") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		reg := lb + "/npm/" + repo + "/"
		spec := p.Name + "@" + p.Version
		out := docker(t, "run", "--rm", "--network", "host", "-e", "REG="+reg, "-e", "SPEC="+spec, nodeImage, "sh", "-euc", sums+`
export npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false npm_config_registry="$REG"
mkdir -p /tmp/app && cd /tmp/app && npm init -y >/dev/null
npm install "$SPEC" >&2
if grep '"resolved"' package-lock.json | grep -v "\"$REG"; then echo "a package resolved elsewhere" >&2; exit 1; fi
mkdir /tmp/pack && cd /tmp/pack && npm pack -q "$SPEC" >&2
sums /tmp/pack/*.tgz`)
		return parseFiles(t, out)
	}
	f.pin = "sha512"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		var doc struct {
			Dist struct {
				Integrity string `json:"integrity"`
			} `json:"dist"`
		}
		upstreamJSON(t, "https://registry.npmjs.org/"+p.Name+"/"+p.Version, nil, &doc)
		sum, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(doc.Dist.Integrity, "sha512-"))
		if err != nil || !strings.HasPrefix(doc.Dist.Integrity, "sha512-") {
			t.Fatalf("%s@%s: upstream integrity %q: %v", p.Name, p.Version, doc.Dist.Integrity, err)
		}
		return hex.EncodeToString(sum)
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+"@"+p.Version+" tarball", oneFile(t, p, files).sha512)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		var doc struct {
			Versions map[string]struct {
				Dist struct {
					Tarball string `json:"tarball"`
				} `json:"dist"`
			} `json:"versions"`
		}
		stashyardJSON(t, lb+"/npm/"+repo+"/"+p.Name, nil, &doc)
		tb := doc.Versions[p.Version].Dist.Tarball
		u, err := url.Parse(tb)
		if err != nil || tb == "" {
			t.Fatalf("no tarball for %s@%s: %q", p.Name, p.Version, tb)
		}
		return u.Path, "/-/" + path.Base(u.Path)
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		return "/npm/" + repo + "/" + p.Name, "/" + p.Name
	}
	return f
}

// PyPI

var pypiNorm = regexp.MustCompile(`[-_.]+`)

func pypiFormat() *format {
	rs := &repos{}
	f := &format{name: "pypi", cut: []string{"pypi.org", "files.pythonhosted.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://pypi.org"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "pypi-remote-"+run, "pypi", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "pypi-"+run, "pypi") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		index := lb + "/pypi/" + repo + "/simple/"
		spec := p.Name + "==" + p.Version
		out := docker(t, "run", "--rm", "--network", "host", "-e", "PIP_INDEX_URL="+index, "-e", "SPEC="+spec,
			"-e", "PIP_TRUSTED_HOST=localhost", "-e", "PIP_DISABLE_PIP_VERSION_CHECK=1", "-e", "PIP_ROOT_USER_ACTION=ignore",
			// Past Stashyard's rate-limit wait (remote.rateLimitWait, 2m): pip's default is 15s.
			"-e", "PIP_TIMEOUT=300",
			pythonImage, "sh", "-euc", sums+`
pip install -q "$SPEC" >&2
pip download -q --no-deps -d /tmp/dl "$SPEC" >&2
sums /tmp/dl/*`)
		return parseFiles(t, out)
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		want := map[string]string{}
		for _, u := range pypiFiles(t, p) {
			want[u.Filename] = u.Digests.SHA256
		}
		for _, fl := range files {
			if want[fl.name] == "" || want[fl.name] != fl.sha256 {
				t.Errorf("%s: sha256 %s, upstream %q", fl.name, fl.sha256, want[fl.name])
			}
		}
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		files := pypiFiles(t, p)
		if len(files) == 0 {
			t.Fatalf("no upstream files for %s %s", p.Name, p.Version)
		}
		want := files[0].Filename
		page := lb + "/pypi/" + repo + "/simple/" + pypiNorm.ReplaceAllString(strings.ToLower(p.Name), "-") + "/"
		code, _, b := stashyardDo(t, "GET", page, nil, map[string]string{"Accept": "text/html"})
		if code != 200 {
			t.Fatalf("simple page: %d %.200s", code, b)
		}
		for _, m := range regexp.MustCompile(`href="([^"#]+)`).FindAllStringSubmatch(string(b), -1) {
			if path.Base(m[1]) == want {
				base, _ := url.Parse(page)
				ref, _ := url.Parse(m[1])
				return base.ResolveReference(ref).Path, "/" + want
			}
		}
		t.Fatalf("%s is not on %s", want, page)
		return "", ""
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		n := pypiNorm.ReplaceAllString(strings.ToLower(p.Name), "-")
		return "/pypi/" + repo + "/simple/" + n + "/", "/simple/" + n + "/"
	}
	return f
}

type pypiFile struct {
	Filename string `json:"filename"`
	Digests  struct {
		SHA256 string `json:"sha256"`
	} `json:"digests"`
}

func pypiFiles(t *testing.T, p pkg) []pypiFile {
	t.Helper()
	var doc struct {
		URLs []pypiFile `json:"urls"`
	}
	upstreamJSON(t, "https://pypi.org/pypi/"+p.Name+"/"+p.Version+"/json", nil, &doc)
	return doc.URLs
}

// Maven

func mavenPath(p pkg) (dir, file string) {
	group, artifact, _ := strings.Cut(p.Name, ":")
	file = artifact + "-" + p.Version
	if p.Classifier != "" {
		file += "-" + p.Classifier
	}
	return strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/" + p.Version, file + ".jar"
}

// mavenUpstream is p's Maven repository: Maven Central unless p names another (Google Maven).
func mavenUpstream(p pkg) string {
	if p.Upstream != "" {
		return p.Upstream
	}
	return mavenCentral
}

func mavenFormat() *format {
	rs := &repos{}
	// Google Maven (maven.google.com) redirects every file to dl.google.com.
	f := &format{name: "maven", cut: []string{"repo.maven.apache.org", "maven.google.com", "dl.google.com"}}
	f.remoteJSON = func(p pkg) string { return fmt.Sprintf(`{"url":%q}`, mavenUpstream(p)) }
	f.remoteFor = func(t *testing.T, p pkg) string {
		name := "maven-remote-" + run
		if mavenUpstream(p) != mavenCentral {
			u, _ := url.Parse(mavenUpstream(p))
			name = "maven-" + strings.Split(u.Hostname(), ".")[1] + "-" + run // maven-google-<run>
		}
		return rs.add(t, name, "maven", f.remoteJSON(p))
	}
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "maven-"+run, "maven") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		coords := p.Name + ":" + p.Version
		if p.Classifier != "" {
			coords += ":jar:" + p.Classifier
		}
		dir, name := mavenPath(p)
		// Maven itself (the dependency plugin and its dependencies) comes from Maven Central. For a package of another
		// upstream (Google Maven), Central's remote is the mirror, and repo is named "upstream" and left out of the
		// mirror, so the package comes from repo (its remote, or the virtual repository).
		central, extra := lb+"/maven/"+repo+"/", ""
		if mavenUpstream(p) != mavenCentral {
			central = lb + "/maven/" + f.remoteFor(t, pkg{}) + "/"
			extra = "upstream::default::" + lb + "/maven/" + repo + "/"
		}
		out := docker(t, "run", "--rm", "--network", "host", "-e", "REPO="+central, "-e", "EXTRA="+extra,
			"-e", "COORDS="+coords, "-e", "JAR="+dir+"/"+name, mavenImage, "sh", "-euc", sums+`
mkdir -p ~/.m2
cat > ~/.m2/settings.xml <<EOF
<settings><mirrors><mirror><id>stashyard</id><mirrorOf>*,!upstream</mirrorOf><url>$REPO</url></mirror></mirrors></settings>
EOF
mvn -B -q org.apache.maven.plugins:maven-dependency-plugin:3.8.1:get -Dartifact="$COORDS" ${EXTRA:+-DremoteRepositories="$EXTRA"} >&2
sums ~/.m2/repository/"$JAR"`)
		return parseFiles(t, out)
	}
	f.pin = "sha1"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		dir, name := mavenPath(p)
		return strings.Fields(string(upstreamGet(t, mavenUpstream(p)+"/"+dir+"/"+name+".sha1")) + " ")[0]
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		_, name := mavenPath(p)
		f.check(t, p, name, oneFile(t, p, files).sha1)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		dir, name := mavenPath(p)
		return "/maven/" + repo + "/" + dir + "/" + name, "/" + name
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		group, artifact, _ := strings.Cut(p.Name, ":")
		rel := strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/maven-metadata.xml"
		return "/maven/" + repo + "/" + rel, "/" + rel
	}
	return f
}

// Docker

var manifestTypes = []string{
	"application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json",
}

// imageRefSep separates an image from its reference: "@" before a digest, ":" before a tag.
func imageRefSep(p pkg) string {
	if pinned(p) {
		return "@"
	}
	return ":"
}

// splitImage splits "host/path" into the registry host and the image path.
func splitImage(name string) (host, image string) {
	host, image, _ = strings.Cut(name, "/")
	return host, image
}

func dockerFormat() *format {
	rs := &repos{}
	f := &format{name: "docker", cut: []string{"mcr.microsoft.com", "ghcr.io", "pkg-containers.githubusercontent.com",
		"docker.io", "cloudflare.docker.com", "docker.com", "public.ecr.aws", "cloudfront.net", "quay.io"}}
	f.remoteJSON = func(p pkg) string {
		host, _ := splitImage(p.Name)
		return fmt.Sprintf(`{"url":"https://%s"}`, host)
	}
	f.remoteFor = func(t *testing.T, p pkg) string {
		host, _ := splitImage(p.Name)
		slug := strings.ReplaceAll(strings.Split(host, ".")[0], "_", "-")
		return rs.add(t, "dk-"+slug+"-"+run, "docker", f.remoteJSON(p))
	}
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "dk-"+run, "docker") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		_, image := splitImage(p.Name)
		ref := strings.TrimPrefix(lb, "http://") + "/" + repo + "/" + image + imageRefSep(p) + p.Version
		_ = exec.Command("docker", "rmi", "-f", ref).Run()
		docker(t, "pull", "-q", ref)
		digests := docker(t, "image", "inspect", "--format", "{{range .RepoDigests}}{{println .}}{{end}}", ref)
		_ = exec.Command("docker", "rmi", "-f", ref).Run()
		for d := range strings.SplitSeq(digests, "\n") {
			if name, dg, ok := strings.Cut(strings.TrimSpace(d), "@sha256:"); ok && strings.HasSuffix(name, "/"+repo+"/"+image) {
				return []file{{name: image + imageRefSep(p) + p.Version, sha256: dg}}
			}
		}
		t.Fatalf("no digest for %s in %q", ref, digests)
		return nil
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		host, image := splitImage(p.Name)
		// A digest pin is content-addressed, so the pin itself is the expected digest: asking the registry again
		// only meets its rate limits (public.ecr.aws answers the runners' HEADs with 429). installAndCache proves
		// the first pull fetched the manifest upstream and the cut-off pulls did not. The nightly run (the full
		// set) still checks that the upstream serves the pinned digest; tags are always looked up upstream.
		want := p.Version
		if !pinned(p) || set == "full" {
			want = upstreamDigest(t, host, image, p.Version)
		}
		if pinned(p) && want != p.Version {
			t.Errorf("%s@%s: the upstream answers with digest %s", p.Name, p.Version, want)
		}
		if len(files) != 1 || "sha256:"+files[0].sha256 != want {
			t.Errorf("%s:%s: digest %v, upstream %s", p.Name, p.Version, files, want)
		}
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		_, image := splitImage(p.Name)
		base := "/v2/" + repo + "/" + image
		hdr := map[string]string{"Accept": strings.Join(manifestTypes, ", ")}
		var m struct {
			Manifests []struct {
				Digest   string `json:"digest"`
				Platform struct {
					OS, Architecture string
				} `json:"platform"`
			} `json:"manifests"`
			Layers []struct {
				Digest string `json:"digest"`
			} `json:"layers"`
		}
		stashyardJSON(t, lb+base+"/manifests/"+p.Version, hdr, &m)
		for _, c := range m.Manifests {
			if c.Platform.OS == "linux" && c.Platform.Architecture == "amd64" {
				stashyardJSON(t, lb+base+"/manifests/"+c.Digest, hdr, &m)
				break
			}
		}
		if len(m.Layers) == 0 {
			t.Fatalf("no layers in %s:%s", p.Name, p.Version)
		}
		d := m.Layers[0].Digest
		return base + "/blobs/" + d, "/blobs/" + d
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		_, image := splitImage(p.Name)
		return "/v2/" + repo + "/" + image + "/manifests/" + p.Version, "/manifests/" + p.Version
	}
	return f
}

var challengeParam = regexp.MustCompile(`(\w+)="([^"]*)"`)

// upstreamDigest asks the registry itself (with an anonymous token if it wants one) for the tag's digest.
func upstreamDigest(t *testing.T, host, image, tag string) string {
	t.Helper()
	if host == "docker.io" {
		host = "registry-1.docker.io"
	}
	u := "https://" + host + "/v2/" + image + "/manifests/" + tag
	hdr := map[string]string{"Accept": strings.Join(manifestTypes, ", ")}
	code, h, _ := upstreamDo(t, "HEAD", u, nil, hdr)
	if code == 401 {
		params := map[string]string{}
		for _, m := range challengeParam.FindAllStringSubmatch(h.Get("Www-Authenticate"), -1) {
			params[m[1]] = m[2]
		}
		var tok struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		}
		q := url.Values{"service": {params["service"]}, "scope": {params["scope"]}}
		upstreamJSON(t, params["realm"]+"?"+q.Encode(), nil, &tok)
		hdr["Authorization"] = "Bearer " + tok.Token + tok.AccessToken
		if tok.Token != "" && tok.AccessToken != "" {
			hdr["Authorization"] = "Bearer " + tok.Token
		}
		code, h, _ = upstreamDo(t, "HEAD", u, nil, hdr)
	}
	if code != 200 {
		t.Fatalf("upstream manifest %s: %d", u, code)
	}
	return h.Get("Docker-Content-Digest")
}
