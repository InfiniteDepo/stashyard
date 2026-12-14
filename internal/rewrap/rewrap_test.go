// SPDX-License-Identifier: Apache-2.0

package rewrap

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/formats/all"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/secret"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

func newKey(t testing.TB) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func newBox(t testing.TB, k secret.Keys) *secret.Box {
	t.Helper()
	b, err := secret.New(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func ptr(s string) *string { return &s }

// sealV1 seals the way releases before key IDs did, with the master key key: "v1:<wrapped data key>:<ciphertext>",
// each AES-256-GCM with the nonce first and no additional data.
func sealV1(t *testing.T, key, plaintext string) string {
	t.Helper()
	gcm := func(k []byte) cipher.AEAD {
		block, err := aes.NewCipher(k)
		if err != nil {
			t.Fatal(err)
		}
		a, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	seal := func(a cipher.AEAD, pt []byte) string {
		nonce := make([]byte, a.NonceSize())
		_, _ = rand.Read(nonce)
		return base64.RawStdEncoding.EncodeToString(a.Seal(nonce, nonce, pt, nil))
	}
	master, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatal(err)
	}
	dk := make([]byte, 32)
	_, _ = rand.Read(dk)
	return "v1:" + seal(gcm(master), dk) + ":" + seal(gcm(dk), []byte(plaintext))
}

// env is a database and storage holding secrets sealed with one key.
type env struct {
	pool      *pgxpool.Pool
	blobs     *blob.Store
	artifacts *artifact.Store
	// plain holds every stored secret's plaintext, by Status reference.
	plain map[string]string
	total int
}

func (e *env) store(box *secret.Box) *Store { return New(e.pool, box, e.blobs, e.artifacts, nil) }

func (e *env) repos(box *secret.Box) *repo.Store {
	return repo.NewStore(e.pool, box, nil, format.Known)
}

// newEnv stores secrets of every kind, sealed with box: remote passwords and export credentials in repository
// definitions, webhook secrets, identity provider tokens, replication peer keys, an apk signing key and a Composer
// GitHub token, and one value in the format from before key IDs.
func newEnv(t *testing.T, key string, remotes int) *env {
	t.Helper()
	box := newBox(t, secret.Keys{Current: key})
	all.Register()
	ctx := context.Background()
	pool := dbtest.New(t)
	driver, err := fs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e := &env{pool: pool, blobs: blob.NewStore(pool, driver), plain: map[string]string{}}
	e.artifacts = artifact.NewStore(pool, e.blobs, slog.New(slog.DiscardHandler))
	repos := e.repos(box)
	for i := range remotes {
		pw := fmt.Sprintf("upstream-password-%d", i)
		if _, err := repos.Create(ctx, &repo.Repository{Name: fmt.Sprintf("remote-%d", i), Format: "generic", Kind: repo.Remote,
			Remote: &repo.RemoteConfig{URL: "https://registry.example.org/files", Username: "u", Password: ptr(pw)}}); err != nil {
			t.Fatal(err)
		}
		e.plain[fmt.Sprintf("repository remote-%d: remote password", i)] = pw
	}
	if _, err := repos.Create(ctx, &repo.Repository{Name: "files", Format: "generic", Kind: repo.Local,
		Local: &repo.LocalConfig{ExportTargets: []repo.ExportTarget{
			{Name: "s3", Type: repo.ExportS3, Bucket: "example-bucket", Credentials: &repo.ExportCredentials{
				AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: ptr("s3-secret")}},
			{Name: "az", Type: repo.ExportAzure, Account: "exampleacct", Container: "archive", Credentials: &repo.ExportCredentials{
				AccountKey: ptr("account-key")}},
			{Name: "az2", Type: repo.ExportAzure, Account: "exampleacct", Container: "archive", Credentials: &repo.ExportCredentials{
				SASToken: ptr("sas-token")}}}}}); err != nil {
		t.Fatal(err)
	}
	e.plain["repository files: export target s3 secretAccessKey"] = "s3-secret"
	e.plain["repository files: export target az accountKey"] = "account-key"
	e.plain["repository files: export target az2 sasToken"] = "sas-token"

	for i := range 3 {
		sealed, err := box.Seal(fmt.Sprintf("webhook-secret-%d", i))
		if err != nil {
			t.Fatal(err)
		}
		if i == 2 {
			// A value sealed before key IDs were recorded: "v1:<wrapped>:<ciphertext>".
			sealed = sealV1(t, key, fmt.Sprintf("webhook-secret-%d", i))
		}
		var id int64
		if err := pool.QueryRow(ctx, `INSERT INTO webhooks (url, secret, events) VALUES ($1, $2, '{*}') RETURNING id`,
			"https://hooks.example.org/"+fmt.Sprint(i), sealed).Scan(&id); err != nil {
			t.Fatal(err)
		}
		e.plain[fmt.Sprintf("global webhook %d: secret", id)] = fmt.Sprintf("webhook-secret-%d", i)
	}

	users := iam.NewStore(pool, nil)
	for i := range 2 {
		u, err := users.CreateUser(ctx, iam.NewUser{Username: fmt.Sprintf("user-%d", i), Password: "a-long-test-password-1"})
		if err != nil {
			t.Fatal(err)
		}
		sealed, _ := box.Seal(fmt.Sprintf("refresh-%d", i))
		if err := users.PutRefreshToken(ctx, u.ID, "oidc:example", sealed); err != nil {
			t.Fatal(err)
		}
		e.plain[fmt.Sprintf("user user-%d: oidc:example token", i)] = fmt.Sprintf("refresh-%d", i)
	}

	for i, peer := range []string{"site-b", "site-c"} {
		key, _ := box.Seal("replication-key-" + peer)
		link, _ := box.Seal("link-key-" + peer)
		if i == 1 {
			link = "" // paired without a link key yet: nothing to rewrap there
		}
		if _, err := pool.Exec(ctx, `INSERT INTO replication_peers (name, sealed_key, sealed_link_key)
			VALUES ($1, $2, nullif($3, ''))`, peer, key, link); err != nil {
			t.Fatal(err)
		}
		e.plain["replication peer "+peer+": key"] = "replication-key-" + peer
		if link != "" {
			e.plain["replication peer "+peer+": link key"] = "link-key-" + peer
		}
	}

	for _, f := range []struct {
		name, format string
		kind         repo.Kind
		path, plain  string
	}{
		{"alpine", "apk", repo.Local, "_apk/key", "apk-signing-key"},
		{"packagist", "composer", repo.Remote, "_composer/github-token", "github-token"},
	} {
		r := &repo.Repository{Name: f.name, Format: f.format, Kind: f.kind}
		if f.kind == repo.Remote {
			r.Remote = &repo.RemoteConfig{URL: "https://repo.packagist.example.org"}
		}
		created, err := repos.Create(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		e.putFile(t, created.ID, f.path, box, f.plain)
		e.plain["repository "+f.name+": "+f.path] = f.plain
	}
	e.total = len(e.plain)
	return e
}

func (e *env) putFile(t *testing.T, repoID int64, path string, box *secret.Box, plain string) {
	t.Helper()
	ctx := context.Background()
	sealed, err := box.Seal(plain)
	if err != nil {
		t.Fatal(err)
	}
	upl, err := e.blobs.Ingest(ctx, strings.NewReader(sealed), blob.Expect{Size: int64(len(sealed))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.artifacts.Put(ctx, repoID, path, upl, artifact.PutOptions{Overwrite: true}); err != nil {
		t.Fatal(err)
	}
}

// opened reads every stored value and opens it with box, by reference.
func (e *env) opened(t *testing.T, box *secret.Box) map[string]string {
	t.Helper()
	s := e.store(box)
	out := map[string]string{}
	for _, loc := range s.locations() {
		var after int64
		for {
			vals, last, more, err := loc.page(context.Background(), after, 1000)
			if err != nil {
				t.Fatal(err)
			}
			if !more {
				break
			}
			after = last
			for _, v := range vals {
				if v.err != nil {
					t.Fatalf("%s: %v", v.ref, v.err)
				}
				pt, err := box.Open(v.sealed)
				if err != nil {
					t.Fatalf("%s: %v", v.ref, err)
				}
				out[v.ref] = pt
			}
		}
	}
	return out
}

func checkPlain(t *testing.T, got, want map[string]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%d values, want %d: %v", len(got), len(want), got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

// gauge returns stashyard_secrets_on_old_keys by key ID.
func gauge(t *testing.T, c *Collector) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(c)
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]float64{}
	for _, mf := range mfs {
		for _, m := range mf.GetMetric() {
			if mf.GetName() == "stashyard_secrets_unreadable" {
				out["unreadable"] = m.GetGauge().GetValue()
				continue
			}
			out[label(m, "key_id")] = m.GetGauge().GetValue()
		}
	}
	return out
}

func label(m *dto.Metric, name string) string {
	for _, l := range m.GetLabel() {
		if l.GetName() == name {
			return l.GetValue()
		}
	}
	return ""
}

func total(r Report) (values, current, failed int) {
	for _, l := range r.Locations {
		values += l.Values
		current += l.Current
		failed += l.Failed
	}
	return
}

// TestRewrap rotates the master key: everything moves to the new key, in batches that survive an interruption,
// a second run changes nothing, and the gauge of values on old keys drops to 0.
func TestRewrap(t *testing.T) {
	ctx := context.Background()
	k1, k2 := newKey(t), newKey(t)
	old := newBox(t, secret.Keys{Current: k1})
	e := newEnv(t, k1, 7)
	id1 := old.CurrentKeyID()

	rotated := newBox(t, secret.Keys{Current: k2, Previous: []string{k1}})
	s := e.store(rotated)
	st, err := s.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.ByKey[id1] != e.total || len(st.ByKey) != 1 || st.Unreadable != 0 {
		t.Fatalf("status before = %+v, want %d on %s", st, e.total, id1)
	}
	c := s.Collector()
	c.Refresh(ctx)
	if g := gauge(t, c); g[id1] != float64(e.total) || len(g) != 2 || g["unreadable"] != 0 {
		t.Fatalf("gauge before = %v", g)
	}

	// A node without the old key refuses to start, naming it.
	err = e.store(newBox(t, secret.Keys{Current: k2})).Check(ctx, false)
	var mk *MissingKeysError
	// The value from before key IDs names no key: no configured key opens it.
	if !errors.As(err, &mk) || mk.Counts[id1] != e.total-1 || mk.Counts[UnknownKey] != 1 || !strings.Contains(err.Error(), id1) ||
		!strings.Contains(err.Error(), "secrets.previousKeys") {
		t.Fatalf("Check without the old key = %v", err)
	}
	if err := e.store(newBox(t, secret.Keys{Current: k2})).Check(ctx, true); err != nil {
		t.Errorf("Check with allowMissingKeys = %v", err)
	}
	if err := s.Check(ctx, false); err != nil {
		t.Errorf("Check with the old key as previous = %v", err)
	}

	// A dry run counts and changes nothing.
	rep, err := s.Rewrap(ctx, Options{DryRun: true})
	if err != nil || rep.Rewrapped() != e.total {
		t.Fatalf("dry run = %+v, %v", rep, err)
	}
	if st, _ := s.Status(ctx); st.ByKey[id1] != e.total {
		t.Fatalf("dry run changed values: %+v", st)
	}

	// Interrupted after its first batch, a run leaves the rest; run again, it finishes.
	cctx, cancel := context.WithCancel(ctx)
	rep, err = s.Rewrap(cctx, Options{BatchSize: 2, AfterBatch: func(string, int) { cancel() }})
	cancel()
	if err == nil || rep.Rewrapped() == 0 || rep.Rewrapped() >= e.total {
		t.Fatalf("interrupted run = rewrapped %d, %v", rep.Rewrapped(), err)
	}
	first := rep.Rewrapped()
	if st, _ := s.Status(ctx); st.ByKey[id1] != e.total-first || st.ByKey[rotated.CurrentKeyID()] != first {
		t.Fatalf("after the interruption: %+v (rewrapped %d)", st, first)
	}
	rep, err = s.Rewrap(ctx, Options{BatchSize: 2})
	if err != nil || rep.Rewrapped() != e.total-first {
		t.Fatalf("resumed run = rewrapped %d, %v; want %d", rep.Rewrapped(), err, e.total-first)
	}

	// Idempotent: nothing left to do.
	rep, err = s.Rewrap(ctx, Options{})
	if values, current, failed := total(rep); err != nil || rep.Rewrapped() != 0 || values != e.total || current != e.total || failed != 0 {
		t.Fatalf("second run = %+v, %v", rep, err)
	}
	c.Refresh(ctx)
	if g := gauge(t, c); g[id1] != 0 || len(g) != 2 {
		t.Errorf("gauge after = %v, want %s at 0", g, id1)
	}

	// The new key alone opens everything, which is unchanged; the old key is no longer needed.
	onlyNew := newBox(t, secret.Keys{Current: k2})
	checkPlain(t, e.opened(t, onlyNew), e.plain)
	if err := e.store(onlyNew).Check(ctx, false); err != nil {
		t.Errorf("Check without the old key after rewrap = %v", err)
	}
	if got := gauge(t, e.store(onlyNew).Collector()); len(got) != 0 {
		t.Errorf("gauge before a refresh = %v", got)
	}
}

// TestRewrapReportsUnknownKeys goes on past values sealed with a key it does not have, and reports them.
func TestRewrapReportsUnknownKeys(t *testing.T) {
	ctx := context.Background()
	k1, k2 := newKey(t), newKey(t)
	e := newEnv(t, k1, 2)
	// Neither key opens the values: the v2 ones name k1, the v1 one names nothing.
	s := e.store(newBox(t, secret.Keys{Current: k2}))
	rep, err := s.Rewrap(ctx, Options{})
	values, _, failed := total(rep)
	if !errors.Is(err, ErrFailed) || failed != e.total || values != e.total || len(rep.Failures) != e.total {
		t.Fatalf("rewrap = %+v, %v", rep, err)
	}
	st, _ := s.Status(ctx)
	if st.ByKey[UnknownKey] != 1 || len(st.Missing(newBox(t, secret.Keys{Current: k2}))) != 2 {
		t.Errorf("status = %+v", st)
	}
}

// TestRewrapConcurrentWithWrites re-wraps while repositories are updated: no update is lost, and every value ends
// on the new key, written by either side.
func TestRewrapConcurrentWithWrites(t *testing.T) {
	ctx := context.Background()
	k1, k2 := newKey(t), newKey(t)
	const remotes = 12
	e := newEnv(t, k1, remotes)
	rotated := newBox(t, secret.Keys{Current: k2, Previous: []string{k1}})
	repos := e.repos(rotated)
	want := map[string]string{}
	for k, v := range e.plain {
		want[k] = v
	}

	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	// Writers: new passwords for even repositories, updates that keep the password for odd ones.
	for w := range 2 {
		wg.Go(func() {
			for round := range 5 {
				for i := w; i < remotes; i += 2 {
					name := fmt.Sprintf("remote-%d", i)
					cur, err := repos.Get(ctx, name)
					if err != nil {
						t.Error(err)
						return
					}
					up := cur.Clone()
					up.Description = fmt.Sprintf("round %d", round)
					if i%2 == 0 {
						pw := fmt.Sprintf("new-password-%d-%d", i, round)
						up.Remote.Password = &pw
						mu.Lock()
						want["repository "+name+": remote password"] = pw
						mu.Unlock()
					}
					if _, err := repos.Update(ctx, name, up); err != nil {
						t.Error(err)
						return
					}
				}
			}
		})
	}
	// Two runs at once, as from two machines: they take turns under the lock.
	reports := make([]Report, 2)
	for i := range reports {
		wg.Go(func() {
			r, err := e.store(rotated).Rewrap(ctx, Options{BatchSize: 1})
			if err != nil {
				t.Error(err)
			}
			reports[i] = r
		})
	}
	wg.Wait()

	if st, _ := e.store(rotated).Status(ctx); st.ByKey[rotated.CurrentKeyID()] != e.total || len(st.ByKey) != 1 {
		t.Errorf("after concurrent writes and runs: %+v", st)
	}
	checkPlain(t, e.opened(t, newBox(t, secret.Keys{Current: k2})), want)
}

// TestWriteOnlyIfUnchanged: a value replaced between the read and the write is left to its writer.
func TestWriteOnlyIfUnchanged(t *testing.T) {
	ctx := context.Background()
	k1, k2 := newKey(t), newKey(t)
	e := newEnv(t, k1, 1)
	rotated := newBox(t, secret.Keys{Current: k2, Previous: []string{k1}})
	s := e.store(rotated)
	for _, loc := range s.locations() {
		vals, _, _, err := loc.page(ctx, 0, 100)
		if err != nil || len(vals) == 0 {
			t.Fatalf("%s: %d values, %v", loc.name, len(vals), err)
		}
		stale := vals[0]
		stale.sealed, _ = newBox(t, secret.Keys{Current: k1}).Seal("not what is stored")
		stale.digest = "sha256:" + strings.Repeat("0", 64)
		next, _, err := rotated.Rewrap(stale.sealed)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := loc.write(ctx, []change{{v: stale, next: next}}); err != nil || n != 0 {
			t.Errorf("%s: write over a changed value = %d, %v", loc.name, n, err)
		}
	}
	checkPlain(t, e.opened(t, rotated), e.plain)
}

// TestUpdateKeepsSecretOnNewKey: an update that keeps a stored secret writes it back on the current key.
func TestUpdateKeepsSecretOnNewKey(t *testing.T) {
	ctx := context.Background()
	k1, k2 := newKey(t), newKey(t)
	e := newEnv(t, k1, 1)
	rotated := newBox(t, secret.Keys{Current: k2, Previous: []string{k1}})
	repos := e.repos(rotated)
	for _, name := range []string{"remote-0", "files"} {
		cur, err := repos.Get(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		up := cur.Clone()
		up.Description = "kept secrets"
		if _, err := repos.Update(ctx, name, up); err != nil {
			t.Fatal(err)
		}
	}
	st, _ := e.store(rotated).Status(ctx)
	// The remote password and three export secrets moved; the other values did not.
	if st.ByKey[rotated.CurrentKeyID()] != 4 {
		t.Errorf("after updates: %+v", st)
	}
	checkPlain(t, e.opened(t, rotated), e.plain)
}

// TestRefreshTokenCheckSurvivesRewrap: an identity provider check that read a token before a rewrap still replaces
// it (keeping the token the provider issued in exchange) or rejects the user, as without the rewrap.
func TestRefreshTokenCheckSurvivesRewrap(t *testing.T) {
	ctx := context.Background()
	k1, k2 := newKey(t), newKey(t)
	e := newEnv(t, k1, 0)
	rotated := newBox(t, secret.Keys{Current: k2, Previous: []string{k1}})
	users := iam.NewStore(e.pool, nil)
	var read []*iam.RefreshToken
	for _, name := range []string{"user-0", "user-1"} {
		u, err := users.GetUser(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		tok, err := users.GetRefreshToken(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		read = append(read, tok)
	}
	if _, err := e.store(rotated).Rewrap(ctx, Options{}); err != nil {
		t.Fatal(err)
	}
	next, _ := rotated.Seal("refresh-issued-by-the-check")
	if ok, err := users.ReplaceRefreshToken(ctx, read[0].UserID, read[0].Sealed, next); err != nil || !ok {
		t.Errorf("replace after a rewrap = %v, %v", ok, err)
	}
	if ok, err := users.RejectExternalUserToken(ctx, read[1].UserID, read[1].Sealed); err != nil || !ok {
		t.Errorf("reject after a rewrap = %v, %v", ok, err)
	}
	// A token stored by a sign-in meanwhile still wins.
	other, _ := rotated.Seal("refresh-from-a-sign-in")
	if ok, err := users.ReplaceRefreshToken(ctx, read[0].UserID, read[0].Sealed, other); err != nil || ok {
		t.Errorf("replace of a token that is no longer stored = %v, %v", ok, err)
	}
}

// TestUnchangedTokenCheckKeepsRewrap: a check whose provider kept the token confirms it with the value it read
// before a rewrap; that must not write the old-key value back.
func TestUnchangedTokenCheckKeepsRewrap(t *testing.T) {
	ctx := context.Background()
	k1, k2 := newKey(t), newKey(t)
	e := newEnv(t, k1, 0)
	rotated := newBox(t, secret.Keys{Current: k2, Previous: []string{k1}})
	users := iam.NewStore(e.pool, nil)
	u, err := users.GetUser(ctx, "user-0")
	if err != nil {
		t.Fatal(err)
	}
	read, err := users.GetRefreshToken(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store(rotated).Rewrap(ctx, Options{}); err != nil {
		t.Fatal(err)
	}
	if ok, err := users.ReplaceRefreshToken(ctx, read.UserID, read.Sealed, read.Sealed); err != nil || !ok {
		t.Fatalf("confirm after a rewrap = %v, %v", ok, err)
	}
	after, err := users.GetRefreshToken(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := newBox(t, secret.Keys{Current: k2}).Open(after.Sealed); err != nil || got != "refresh-0" {
		t.Errorf("after the confirm, the new key alone opens %q, %v: the rewrap was undone", got, err)
	}
}

// TestUnreadableFileKeepsKeys: a sealed file that cannot be read is counted and reported, so its key is not taken
// for unneeded.
func TestUnreadableFileKeepsKeys(t *testing.T) {
	ctx := context.Background()
	k1, k2 := newKey(t), newKey(t)
	e := newEnv(t, k1, 1)
	rotated := newBox(t, secret.Keys{Current: k2, Previous: []string{k1}})
	// The apk signing key's blob goes missing from storage.
	missing := "sha256:" + strings.Repeat("ab", 32)
	if _, err := e.pool.Exec(ctx, `INSERT INTO blobs (digest, size) VALUES ($1, 10)`, missing); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pool.Exec(ctx, `UPDATE artifacts SET blob_digest = $1, size = 10 WHERE path = '_apk/key'`, missing); err != nil {
		t.Fatal(err)
	}
	s := e.store(rotated)
	rep, err := s.Rewrap(ctx, Options{})
	if !errors.Is(err, ErrFailed) || len(rep.Failures) != 1 || !strings.Contains(rep.Failures[0].Ref, "_apk/key") {
		t.Fatalf("rewrap = %+v, %v", rep, err)
	}
	st, err := s.Status(ctx)
	if err != nil || st.Unreadable != 1 || len(st.OnOldKeys()) != 0 || st.Removable() {
		t.Fatalf("status = %+v (removable %v), %v", st, st.Removable(), err)
	}
	c := s.Collector()
	c.Refresh(ctx)
	if g := gauge(t, c); g["unreadable"] != 1 {
		t.Errorf("metrics = %v", g)
	}
}

// TestDerivationChangeOnce: allowDerivationChange replaces only the fingerprint it names, once; nodes with the
// old or yet another root, started afterwards with the same setting, refuse to start.
func TestDerivationChangeOnce(t *testing.T) {
	ctx := context.Background()
	k1, k2, k3 := newKey(t), newKey(t), newKey(t)
	e := newEnv(t, k1, 0)
	check := func(key, allow string) error {
		return e.store(newBox(t, secret.Keys{Current: key})).CheckDerivation(ctx, allow)
	}
	if err := check(k1, ""); err != nil {
		t.Fatal(err)
	}
	fp1 := newBox(t, secret.Keys{Current: k1}).DerivationFingerprint()
	var dc *DerivationChangedError
	if err := check(k2, ""); !errors.As(err, &dc) || dc.Recorded != fp1 || !strings.Contains(err.Error(), "allowDerivationChange to "+fp1) {
		t.Fatalf("a changed root without the setting = %v", err)
	}
	if err := check(k2, fp1); err != nil {
		t.Fatalf("the change the setting names = %v", err)
	}
	// Nodes alternate: the old root, and a third one, refuse even with the same setting.
	for _, k := range []string{k1, k3, k1} {
		if err := check(k, fp1); !errors.As(err, &dc) || dc.Allowed != fp1 {
			t.Errorf("a node with another root after the change = %v", err)
		}
	}
	if err := check(k2, fp1); err != nil {
		t.Errorf("the new root again = %v", err)
	}
	if err := check(k2, ""); err != nil {
		t.Errorf("the new root without the setting = %v", err)
	}
}

// TestFileCacheBounded: the sealed-file cache keeps only the blobs the last scan saw.
func TestFileCacheBounded(t *testing.T) {
	ctx := context.Background()
	k1, k2 := newKey(t), newKey(t)
	e := newEnv(t, k1, 0)
	s := e.store(newBox(t, secret.Keys{Current: k2, Previous: []string{k1}}))
	count := func() int {
		n := 0
		s.files.Range(func(_, _ any) bool { n++; return true })
		return n
	}
	for range 3 {
		if _, err := s.Rewrap(ctx, Options{}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Status(ctx); err != nil {
			t.Fatal(err)
		}
		if n := count(); n != 2 {
			t.Errorf("cache holds %d blobs, want the 2 sealed files", n)
		}
	}
}

// TestDerivationChangeRace: nodes with different new roots, all allowed to replace the same fingerprint, start at
// once; exactly one replaces it.
func TestDerivationChangeRace(t *testing.T) {
	ctx := context.Background()
	k0 := newKey(t)
	e := newEnv(t, k0, 0)
	if err := e.store(newBox(t, secret.Keys{Current: k0})).CheckDerivation(ctx, ""); err != nil {
		t.Fatal(err)
	}
	fp0 := newBox(t, secret.Keys{Current: k0}).DerivationFingerprint()
	const nodes = 8
	stores := make([]*Store, nodes)
	for i := range stores {
		stores[i] = e.store(newBox(t, secret.Keys{Current: newKey(t)}))
	}
	var (
		wg    sync.WaitGroup
		start = make(chan struct{})
		errs  = make([]error, nodes)
	)
	for i := range stores {
		wg.Go(func() {
			<-start
			errs[i] = stores[i].CheckDerivation(ctx, fp0)
		})
	}
	close(start)
	wg.Wait()
	ok := 0
	for _, err := range errs {
		var dc *DerivationChangedError
		switch {
		case err == nil:
			ok++
		case !errors.As(err, &dc):
			t.Errorf("unexpected error: %v", err)
		}
	}
	if ok != 1 {
		t.Errorf("%d nodes replaced the fingerprint, want 1", ok)
	}
}
