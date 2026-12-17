// SPDX-License-Identifier: Apache-2.0

package vuln_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/notify"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// trivyFixture is a small Trivy DB of synthetic data, in the layout trivy-db writes (schema 2): never a copy of the
// real database. Its buckets are those of pkg/vulnsrc in github.com/aquasecurity/trivy-db.
type trivyFixture struct {
	// buckets: bucket path -> key -> JSON value; a path's elements are nested buckets.
	buckets map[string]map[string]any
	version int
}

func newTrivyFixture() *trivyFixture {
	f := &trivyFixture{buckets: map[string]map[string]any{}, version: 2}
	f.put("vulnerability", "CVE-2026-1000", map[string]any{"Title": "openssl: synthetic flaw",
		"VendorSeverity": map[string]int{"nvd": 4, "redhat": 2, "amazon": 3},
		"CVSS":           map[string]any{"nvd": map[string]any{"V3Score": 9.8}},
		"References":     []string{"https://example.org/CVE-2026-1000", "ftp://example.org/x"},
		"PublishedDate":  "2026-10-01T00:00:00Z", "LastModifiedDate": "2026-11-01T00:00:00Z"})
	// Rated by NVD and GitHub only: the highest wins.
	f.put("vulnerability", "CVE-2026-1001", map[string]any{"Description": "Second synthetic flaw\nmore",
		"VendorSeverity": map[string]int{"nvd": 3, "ghsa": 4}})
	f.put("vulnerability", "SUSE-SU-2026:0001-1", map[string]any{"Title": "Security update for openssl-3",
		"VendorSeverity": map[string]int{"suse-cvrf": 3}})
	f.put("data-source", "Red Hat", map[string]string{"ID": "redhat-oval", "Name": "Red Hat OVAL v2",
		"URL": "https://www.redhat.com/security/data/oval/v2/"})
	f.put("data-source", "amazon linux 2023", map[string]string{"ID": "amazon", "Name": "Amazon Linux Security Center",
		"URL": "https://alas.aws.amazon.com/"})
	f.put("data-source", "SUSE Linux Enterprise 15.6", map[string]string{"ID": "suse-cvrf", "Name": "SUSE CVRF",
		"URL": "https://ftp.suse.com/pub/projects/security/cvrf/"})
	f.put("Red Hat CPE/cpe", "0", "cpe:/o:redhat:enterprise_linux:9::baseos")
	f.put("Red Hat CPE/cpe", "1", "cpe:/a:redhat:rhel_eus:9.2::appstream")
	f.put("Red Hat CPE/cpe", "2", "cpe:/o:redhat:enterprise_linux:8::baseos")
	cve := func(id string, sev int) map[string]any { return map[string]any{"ID": id, "Severity": sev} }
	f.put("Red Hat/openssl", "RHSA-2026:0001", map[string]any{"Entries": []map[string]any{
		{"FixedVersion": "1:3.0.7-27.el9", "Affected": []int{0}, "Cves": []any{cve("CVE-2026-1000", 2)}},
		// An extended support stream's fix: not RHEL 9's.
		{"FixedVersion": "1:3.0.7-30.el9_2", "Affected": []int{1}, "Cves": []any{cve("CVE-2026-1000", 2)}},
	}})
	// Not fixed (status affected), and rated by no vendor.
	f.put("Red Hat/openssl", "CVE-2026-1001", map[string]any{"Entries": []map[string]any{
		{"Status": 2, "Affected": []int{0}, "Cves": []any{cve("CVE-2026-1001", 0)}}}})
	f.put("Red Hat/curl", "CVE-2026-1001", map[string]any{"Entries": []map[string]any{
		{"Status": 1, "Affected": []int{0}, "Cves": []any{cve("CVE-2026-1001", 0)}}}}) // not affected
	f.put("Red Hat/nodejs:18::nodejs", "CVE-2026-1000", map[string]any{"Entries": []map[string]any{
		{"FixedVersion": "1:18.0.1-1.el9", "Affected": []int{0}, "Cves": []any{cve("CVE-2026-1000", 2)}}}})
	f.put("amazon linux 2023/openssl", "CVE-2026-1000", map[string]any{"FixedVersion": "1:3.0.8-1.amzn2023", "Severity": 3})
	f.put("SUSE Linux Enterprise 15.6/libopenssl3", "SUSE-SU-2026:0001-1", map[string]any{"FixedVersion": "3.1.4-150600.5.1"})
	f.put("SUSE Linux Enterprise Micro 5.5/libopenssl3", "SUSE-SU-2026:0001-1", map[string]any{"FixedVersion": "3.1.4-1"})
	f.put("rocky 9/openssl", "CVE-2026-1000", map[string]any{"FixedVersion": "1:3.0.7-28.el9_4"})
	return f
}

func (f *trivyFixture) put(path, key string, v any) {
	if f.buckets[path] == nil {
		f.buckets[path] = map[string]any{}
	}
	f.buckets[path][key] = v
}

// file writes trivy.db and metadata.json into dir, returning the DB's path.
func (f *trivyFixture) file(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "trivy.db")
	bdb, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = bdb.Update(func(tx *bolt.Tx) error {
		for p, kv := range f.buckets {
			names := strings.Split(p, "/")
			if strings.HasPrefix(p, "Red Hat/") && strings.Contains(p, "::") {
				names = []string{"Red Hat", strings.TrimPrefix(p, "Red Hat/")}
			}
			b, err := tx.CreateBucketIfNotExists([]byte(names[0]))
			if err != nil {
				return err
			}
			for _, n := range names[1:] {
				if b, err = b.CreateBucketIfNotExists([]byte(n)); err != nil {
					return err
				}
			}
			for k, v := range kv {
				raw, err := json.Marshal(v)
				if err != nil {
					return err
				}
				if err := b.Put([]byte(k), raw); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if cerr := bdb.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	meta := fmt.Sprintf(`{"Version":%d,"NextUpdate":"2026-12-13T06:00:00Z","UpdatedAt":"2026-12-13T00:00:00Z"}`, f.version)
	if err := os.WriteFile(filepath.Join(dir, "metadata.json"), []byte(meta), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// archive returns the DB as db.tar.gz, as the OCI layer holds it.
func (f *trivyFixture) archive(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	f.file(t, dir)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, name := range []string{"trivy.db", "metadata.json"} {
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- test file
		if err != nil {
			t.Fatal(err)
		}
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func hasSource(f vuln.Finding, name, url string) bool {
	for _, s := range f.Sources {
		if s.Name == name && s.URL == url {
			return true
		}
	}
	return false
}

func TestTrivyDBImport(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	dir := t.TempDir()
	archive := filepath.Join(dir, "db.tar.gz")
	writeFile(t, archive, newTrivyFixture().archive(t))
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, URL: "file://" + archive})
	changed, err := st.RefreshTrivy(ctx)
	if !changed || err != nil {
		t.Fatalf("refresh = %v, %v", changed, err)
	}
	g := vuln.NewGate(st, nil, vuln.Options{})

	// RHEL 9: Red Hat rates CVE-2026-1000 moderate where NVD says critical; the vendor's rating wins.
	fs := findings(t, g, "pkg:rpm/redhat/openssl@3.0.7-20.el9?distro=redhat-9&epoch=1")
	if len(fs) != 2 {
		t.Fatalf("RHEL 9 openssl = %+v", fs)
	}
	byID := map[string]vuln.Finding{}
	for _, f := range fs {
		byID[f.ID] = f
	}
	f := byID["CVE-2026-1000"]
	if f.Severity != vuln.Medium || f.SeveritySource != "redhat" || strings.Join(f.Fixed, ",") != "1:3.0.7-27.el9" ||
		f.Summary != "openssl: synthetic flaw" || f.Score < 9.79 || f.Score > 9.81 || len(f.Refs) != 1 ||
		!hasSource(f, "Red Hat OVAL v2", "https://access.redhat.com/security/cve/CVE-2026-1000") {
		t.Errorf("CVE-2026-1000 = %+v", f)
	}
	// No vendor rating: the highest of the others (GitHub's critical over NVD's high), and no fix.
	if f := byID["CVE-2026-1001"]; f.Severity != vuln.Critical || f.SeveritySource != "ghsa" || len(f.Fixed) != 0 ||
		f.Summary != "Second synthetic flaw" {
		t.Errorf("CVE-2026-1001 = %+v", f)
	}
	if fs := findings(t, g, "pkg:rpm/redhat/openssl@3.0.7-27.el9?distro=redhat-9&epoch=1"); len(fs) != 1 || fs[0].ID != "CVE-2026-1001" {
		t.Errorf("fixed RHEL 9 openssl = %+v", fs)
	}
	for _, purl := range []string{
		"pkg:rpm/redhat/openssl@3.0.7-20.el8?distro=redhat-8&epoch=1",   // RHEL 8's CPE names no openssl entry
		"pkg:rpm/redhat/curl@7.76.1-1.el9?distro=redhat-9",              // not affected
		"pkg:rpm/redhat/nodejs@18.0.0-1.el9?distro=redhat-9&epoch=1",    // a module stream's package
		"pkg:rpm/suse/libopenssl3@3.1.4-1?distro=suse-15.5",             // another service pack
		"pkg:rpm/rocky-linux/openssl@3.0.7-20.el9?distro=rocky-linux-9", // rocky is not imported by default
	} {
		if fs := findings(t, g, purl); len(fs) != 0 {
			t.Errorf("%s = %+v", purl, fs)
		}
	}
	fs = findings(t, g, "pkg:rpm/amzn/openssl@3.0.8-0.amzn2023?distro=amzn-2023&epoch=1")
	if len(fs) != 1 || fs[0].Severity != vuln.High || fs[0].SeveritySource != "amazon" ||
		!hasSource(fs[0], "Amazon Linux Security Center", "https://alas.aws.amazon.com/") {
		t.Errorf("Amazon Linux 2023 openssl = %+v", fs)
	}
	fs = findings(t, g, "pkg:rpm/suse/libopenssl3@3.1.4-150600.4.1?distro=suse-15.6")
	if len(fs) != 1 || fs[0].ID != "SUSE-SU-2026:0001-1" || fs[0].Severity != vuln.High || fs[0].SeveritySource != "suse-cvrf" {
		t.Errorf("SLES 15.6 libopenssl3 = %+v", fs)
	}

	adv, err := st.GetAdvisory(ctx, "CVE-2026-1000")
	if err != nil || adv.Source != vuln.SourceTrivy || adv.Severity != vuln.Critical || len(adv.Affected) != 2 ||
		len(adv.Attributions) != 2 || adv.Published == nil || adv.Modified.UTC().Format(time.DateOnly) != "2026-11-01" {
		t.Errorf("advisory = %+v, %v", adv, err)
	}
	feed := trivyFeed(t, st)
	if feed.Advisories != 3 || feed.Error != "" || feed.RefreshedAt == nil {
		t.Errorf("feed = %+v", feed)
	}

	// Unchanged: nothing is imported again.
	gen, _ := st.Generation(ctx)
	if changed, err := st.RefreshTrivy(ctx); changed || err != nil {
		t.Errorf("unchanged refresh = %v, %v", changed, err)
	}
	if g2, _ := st.Generation(ctx); g2 != gen {
		t.Errorf("generation %d -> %d on an unchanged DB", gen, g2)
	}

	// Rocky Linux and AlmaLinux are opt-in.
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, URL: "file://" + archive, Distributions: []string{"rocky"}})
	if _, err := st.ImportUpload(ctx, vuln.TrivyFeed, bytes.NewReader(newTrivyFixture().archive(t)), 1<<30); err != nil {
		t.Fatal(err)
	}
	g = vuln.NewGate(st, nil, vuln.Options{})
	if fs := findings(t, g, "pkg:rpm/rocky-linux/openssl@3.0.7-20.el9?distro=rocky-linux-9&epoch=1"); len(fs) != 1 ||
		fs[0].Severity != vuln.Critical || fs[0].SeveritySource != "nvd" {
		t.Errorf("Rocky Linux 9 openssl = %+v", fs)
	}
	if fs := findings(t, g, "pkg:rpm/redhat/openssl@3.0.7-20.el9?distro=redhat-9&epoch=1"); len(fs) != 0 {
		t.Errorf("an upload with only rocky kept Red Hat's advisories: %+v", fs)
	}
}

func trivyFeed(t *testing.T, st *vuln.Store) vuln.Feed {
	t.Helper()
	feeds, err := st.Feeds(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range feeds {
		if f.Name == vuln.TrivyFeed {
			return f
		}
	}
	t.Fatalf("no Trivy feed in %+v", feeds)
	return vuln.Feed{}
}

func TestTrivyDBRefused(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	dir := t.TempDir()
	old := newTrivyFixture()
	old.version = 1
	writeFile(t, filepath.Join(dir, "v1.tar.gz"), old.archive(t))
	writeFile(t, filepath.Join(dir, "garbage.tar.gz"), []byte("not gzip"))
	empty := newTrivyFixture()
	empty.buckets = map[string]map[string]any{"vulnerability": {}}
	writeFile(t, filepath.Join(dir, "empty.tar.gz"), empty.archive(t))
	for name, want := range map[string]string{"v1.tar.gz": "schema version 1", "garbage.tar.gz": "invalid Trivy DB",
		"empty.tar.gz": "no advisories"} {
		st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, URL: "file://" + filepath.Join(dir, name)})
		if _, err := st.RefreshTrivy(ctx); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
		if f := trivyFeed(t, st); !strings.Contains(f.Error, want) || f.Advisories != 0 {
			t.Errorf("%s: feed = %+v", name, f)
		}
	}
	if _, err := st.ImportUpload(ctx, vuln.TrivyFeed, strings.NewReader("x"), 1<<20); !errors.Is(err, vuln.ErrInvalidFeed) {
		t.Errorf("bad upload: %v", err)
	}
	if changed, err := (vuln.NewStore(dbtest.New(t))).RefreshTrivy(ctx); changed || err != nil {
		t.Errorf("disabled = %v, %v", changed, err)
	}
}

// TestTrivyDBSettings: other distributions import the same DB again; uploads only with no repository; and turning
// the feed off removes what it imported.
func TestTrivyDBSettings(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	dir := t.TempDir()
	archive := filepath.Join(dir, "db.tar.gz")
	writeFile(t, archive, newTrivyFixture().archive(t))
	rocky := "pkg:rpm/rocky-linux/openssl@3.0.7-20.el9?distro=rocky-linux-9&epoch=1"
	rhel := "pkg:rpm/redhat/openssl@3.0.7-20.el9?distro=redhat-9&epoch=1"
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, URL: "file://" + archive})
	if changed, err := st.RefreshTrivy(ctx); !changed || err != nil {
		t.Fatalf("refresh = %v, %v", changed, err)
	}
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, URL: "file://" + archive, Distributions: []string{"rocky", "redhat"}})
	if changed, err := st.RefreshTrivy(ctx); !changed || err != nil {
		t.Fatalf("refresh with rocky = %v, %v", changed, err)
	}
	if fs := findings(t, vuln.NewGate(st, nil, vuln.Options{}), rocky); len(fs) != 1 {
		t.Errorf("rocky = %+v", fs)
	}
	// The same families in another order are the same import.
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, URL: "file://" + archive, Distributions: []string{"redhat", "rocky"}})
	if changed, err := st.RefreshTrivy(ctx); changed || err != nil {
		t.Errorf("unchanged refresh = %v, %v", changed, err)
	}

	// Uploads only: refreshes leave the upload alone.
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true})
	if _, err := st.ImportUpload(ctx, vuln.TrivyFeed, bytes.NewReader(newTrivyFixture().archive(t)), 1<<30); err != nil {
		t.Fatal(err)
	}
	if changed, err := st.RefreshTrivy(ctx); changed || err != nil {
		t.Errorf("uploads-only refresh = %v, %v", changed, err)
	}
	if fs := findings(t, vuln.NewGate(st, nil, vuln.Options{}), rhel); len(fs) != 2 {
		t.Errorf("uploaded = %+v", fs)
	}

	// Off: uploads are refused, and the next refresh removes the feed's advisories, once.
	st.SetTrivyDB(vuln.TrivyDBOptions{})
	if _, err := st.ImportUpload(ctx, vuln.TrivyFeed, bytes.NewReader(newTrivyFixture().archive(t)), 1<<30); err == nil ||
		!strings.Contains(err.Error(), "not enabled") {
		t.Errorf("upload while off: %v", err)
	}
	gen, _ := st.Generation(ctx)
	if changed, err := st.RefreshTrivy(ctx); !changed || err != nil {
		t.Errorf("refresh while off = %v, %v", changed, err)
	}
	if g2, _ := st.Generation(ctx); g2 == gen {
		t.Error("removing the advisories kept the generation")
	}
	if fs := findings(t, vuln.NewGate(st, nil, vuln.Options{}), rhel); len(fs) != 0 {
		t.Errorf("after turning it off = %+v", fs)
	}
	if _, err := st.GetAdvisory(ctx, "CVE-2026-1001"); !errors.Is(err, vuln.ErrNotFound) {
		t.Errorf("advisory after turning it off: %v", err)
	}
	feeds, err := st.Feeds(ctx)
	if err != nil || slices.ContainsFunc(feeds, func(f vuln.Feed) bool { return f.Name == vuln.TrivyFeed }) {
		t.Errorf("feeds = %+v, %v", feeds, err)
	}
	if changed, err := st.RefreshTrivy(ctx); changed || err != nil {
		t.Errorf("second refresh while off = %v, %v", changed, err)
	}
}

// TestTrivyDBArches reads Rocky Linux's and AlmaLinux's entries per fix: the top-level fixed version is only the
// x86_64 or noarch one ("0.0.0" for a package built for aarch64 only), so each entry is a range of its own, for the
// architectures it names.
func TestTrivyDBArches(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	fx := newTrivyFixture()
	fx.put("rocky 9/kernel-64k", "CVE-2026-1000", map[string]any{"FixedVersion": "0.0.0", "Entries": []map[string]any{
		{"FixedVersion": "5.14.0-427.13.1.el9_4", "Arches": []string{"aarch64"}, "VendorIDs": []string{"RLSA-2026:0002"}}}})
	fx.put("alma 9/kernel", "CVE-2026-1000", map[string]any{"FixedVersion": "5.14.0-427.13.1.el9_4", "Entries": []map[string]any{
		{"FixedVersion": "5.14.0-427.13.1.el9_4", "Arches": []string{"x86_64", "noarch"}},
		{"FixedVersion": "5.14.0-430.1.1.el9_4", "Arches": []string{"aarch64"}}}})
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, Distributions: []string{"rocky", "alma"}})
	if _, err := st.ImportUpload(ctx, vuln.TrivyFeed, bytes.NewReader(fx.archive(t)), 1<<30); err != nil {
		t.Fatal(err)
	}
	g := vuln.NewGate(st, nil, vuln.Options{})
	for purl, want := range map[string]string{
		"pkg:rpm/rocky-linux/kernel-64k@5.14.0-362.8.1.el9_3?arch=aarch64&distro=rocky-linux-9":  "5.14.0-427.13.1.el9_4",
		"pkg:rpm/rocky-linux/kernel-64k@5.14.0-362.8.1.el9_3?distro=rocky-linux-9":               "5.14.0-427.13.1.el9_4",
		"pkg:rpm/rocky-linux/kernel-64k@5.14.0-427.13.1.el9_4?arch=aarch64&distro=rocky-linux-9": "-",
		"pkg:rpm/almalinux/kernel@5.14.0-428.1.1.el9_4?arch=x86_64&distro=almalinux-9":           "-",
		"pkg:rpm/almalinux/kernel@5.14.0-428.1.1.el9_4?arch=aarch64&distro=almalinux-9":          "5.14.0-430.1.1.el9_4",
		// No arch: every entry counts.
		"pkg:rpm/almalinux/kernel@5.14.0-428.1.1.el9_4?distro=almalinux-9": "5.14.0-430.1.1.el9_4",
		"pkg:rpm/almalinux/kernel@5.14.0-362.8.1.el9_3?distro=almalinux-9": "5.14.0-427.13.1.el9_4,5.14.0-430.1.1.el9_4",
	} {
		fs := findings(t, g, purl)
		got := "-"
		if len(fs) == 1 {
			got = strings.Join(fs[0].Fixed, ",")
		} else if len(fs) > 1 {
			got = fmt.Sprintf("%d findings", len(fs))
		}
		if got != want {
			t.Errorf("%s: fixed %s, want %s (%+v)", purl, got, want, fs)
		}
	}
}

// TestTrivyDBCorrupt imports a DB file whose pages are corrupt, which bbolt answers with a panic: the import fails
// and the feed says why, and the process lives on.
func TestTrivyDBCorrupt(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	dir := t.TempDir()
	path := newTrivyFixture().file(t, dir)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Each page starts with its id (8 bytes), then its flags (2); the page size is in the first meta page, after its
	// header (16 bytes), magic and version. Pages 0 and 1 are the meta pages, which bbolt checksums.
	pageSize := int(binary.LittleEndian.Uint32(data[24:]))
	if pageSize < 1024 || len(data)%pageSize != 0 || len(data)/pageSize < 3 {
		t.Fatalf("page size %d, file size %d", pageSize, len(data))
	}
	for p := 2 * pageSize; p < len(data); p += pageSize {
		binary.LittleEndian.PutUint16(data[p+8:], 0xff00)
	}
	writeFile(t, path, data)
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, URL: "file://" + dir})
	if _, err := st.RefreshTrivy(ctx); !errors.Is(err, vuln.ErrInvalidTrivyDB) {
		t.Errorf("refresh = %v", err)
	}
	if f := trivyFeed(t, st); !strings.Contains(f.Error, "invalid Trivy DB") || f.Advisories != 0 {
		t.Errorf("feed = %+v", f)
	}
}

// TestTrivyDBFromCache reads the DB the way Trivy's own cache holds it: <cacheDir>/db/trivy.db and metadata.json.
func TestTrivyDBFromCache(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	dir := t.TempDir()
	newTrivyFixture().file(t, dir)
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, URL: "file://" + dir})
	if changed, err := st.RefreshTrivy(ctx); !changed || err != nil {
		t.Fatalf("refresh = %v, %v", changed, err)
	}
	if f := trivyFeed(t, st); f.Advisories != 3 {
		t.Errorf("feed = %+v", f)
	}
}

// TestTrivyDBAndOSV merges an OSV advisory and the Trivy DB's record of the same CVE into one finding with both
// sources, keeps records with the same id from both apart, and drops cached matches on every node.
func TestTrivyDBAndOSV(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := dbtest.New(t)
	st := vuln.NewStore(pool)
	bus := notify.NewBus(pool, slog.New(slog.DiscardHandler))
	go bus.Run(ctx)
	<-bus.Ready()
	g := vuln.NewGate(st, bus, vuln.Options{})

	// Rocky Linux's own advisory rates the CVE low.
	rlsa := osv("RLSA-2026:0001", []string{"CVE-2026-1000"}, "Rocky Linux:9", "openssl", "LOW",
		map[string]string{"introduced": "0"}, map[string]string{"fixed": "1:3.0.7-25.el9"})
	rocky := zipOf(t, rlsa)
	if _, err := st.ImportZip(ctx, "Rocky Linux", bytes.NewReader(rocky), int64(len(rocky)), "r1"); err != nil {
		t.Fatal(err)
	}
	// An OSV record named like a Trivy DB record (OSV's Alpine advisories are named by CVE).
	alpine := zipOf(t, osv("CVE-2026-1000", nil, "Alpine:v3.20", "openssl", "", map[string]string{"introduced": "0"},
		map[string]string{"fixed": "3.3.2-r0"}))
	if _, err := st.ImportZip(ctx, "Alpine", bytes.NewReader(alpine), int64(len(alpine)), "a1"); err != nil {
		t.Fatal(err)
	}
	purl := "pkg:rpm/rocky-linux/openssl@3.0.7-20.el9?distro=rocky-linux-9&epoch=1"
	if fs := findings(t, g, purl); len(fs) != 1 || len(fs[0].Sources) != 1 { // cached now
		t.Fatalf("OSV only = %+v", fs)
	}

	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, Distributions: []string{"rocky", "redhat"}})
	if _, err := st.ImportUpload(ctx, vuln.TrivyFeed, bytes.NewReader(newTrivyFixture().archive(t)), 1<<30); err != nil {
		t.Fatal(err)
	}
	var fs []vuln.Finding
	deadline := time.Now().Add(5 * time.Second)
	for {
		fs = findings(t, g, purl)
		if len(fs) == 1 && len(fs[0].Sources) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the gate still serves cached matches: %+v", fs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	f := fs[0]
	// One finding: fixed versions from both; Rocky Linux's own rating (low) wins over NVD's critical, which is all
	// the Trivy DB has for Rocky Linux.
	if f.ID != "CVE-2026-1000" || strings.Join(f.Aliases, ",") != "RLSA-2026:0001" || f.Severity != vuln.Low ||
		f.SeveritySource != "osv" || strings.Join(f.Fixed, ",") != "1:3.0.7-25.el9,1:3.0.7-28.el9_4" ||
		!hasSource(f, "OSV", "https://osv.dev/vulnerability/RLSA-2026:0001") {
		t.Errorf("merged = %+v", f)
	}
	// Between the two fixes, Trivy's record alone still counts it: either source's "affected" counts.
	if fs := findings(t, g, "pkg:rpm/rocky-linux/openssl@3.0.7-26.el9?distro=rocky-linux-9&epoch=1"); len(fs) != 1 ||
		fs[0].Severity != vuln.Critical || fs[0].SeveritySource != "nvd" {
		t.Errorf("between the fixes = %+v", fs)
	}

	// Both CVE-2026-1000 records are kept; OSV's is the one shown by id, and refreshing either source keeps the
	// other's.
	adv, err := st.GetAdvisory(ctx, "CVE-2026-1000")
	if err != nil || adv.Source != vuln.SourceOSV || len(adv.Affected) != 1 || adv.Affected[0].Ecosystem != "Alpine:v3.20" ||
		len(adv.Attributions) != 1 || adv.Attributions[0].URL != "https://osv.dev/vulnerability/CVE-2026-1000" {
		t.Errorf("advisory = %+v, %v", adv, err)
	}
	if _, err := st.ImportZip(ctx, "Alpine", bytes.NewReader(alpine), int64(len(alpine)), "a2"); err != nil {
		t.Fatal(err)
	}
	if fs := findings(t, vuln.NewGate(st, nil, vuln.Options{}), "pkg:rpm/redhat/openssl@3.0.7-20.el9?distro=redhat-9&epoch=1"); len(fs) != 2 {
		t.Errorf("an OSV import dropped Trivy DB records: %+v", fs)
	}
	if fs := findings(t, vuln.NewGate(st, nil, vuln.Options{}), "pkg:apk/alpine/openssl@3.3.1-r0?distro=alpine-3.20"); len(fs) != 1 ||
		fs[0].Sources[0].Source != vuln.SourceOSV {
		t.Errorf("Alpine = %+v", fs)
	}
}

// TestTrivyDBRollingUpgrade checks that nodes of the release before the Trivy DB keep working beside nodes that
// import it: the schema is that release's, its OSV import (the same statements as today's) keeps the Trivy DB's
// records, and its match finds each CVE once, the Trivy DB's record merged with OSV's.
func TestTrivyDBRollingUpgrade(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	st := vuln.NewStore(pool)
	rlsa := osv("RLSA-2026:0001", []string{"CVE-2026-1000"}, "Rocky Linux:9", "openssl", "LOW",
		map[string]string{"introduced": "0"}, map[string]string{"fixed": "1:3.0.7-25.el9"})
	rocky := zipOf(t, rlsa)
	alpine := zipOf(t, osv("CVE-2026-1000", nil, "Alpine:v3.20", "openssl", "", map[string]string{"introduced": "0"},
		map[string]string{"fixed": "3.3.2-r0"}))
	for feed, z := range map[string][]byte{"Rocky Linux": rocky, "Alpine": alpine} {
		if _, err := st.ImportZip(ctx, feed, bytes.NewReader(z), int64(len(z)), "1"); err != nil {
			t.Fatal(err)
		}
	}
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, Distributions: []string{"rocky", "redhat"}})
	if _, err := st.ImportUpload(ctx, vuln.TrivyFeed, bytes.NewReader(newTrivyFixture().archive(t)), 1<<30); err != nil {
		t.Fatal(err)
	}
	// The previous release's OSV import, after the Trivy DB's: both stay.
	for feed, z := range map[string][]byte{"Rocky Linux": rocky, "Alpine": alpine} {
		if _, err := st.ImportZip(ctx, feed, bytes.NewReader(z), int64(len(z)), "2"); err != nil {
			t.Fatal(err)
		}
	}
	for purl, want := range map[string][]string{
		"pkg:rpm/rocky-linux/openssl@3.0.7-20.el9?distro=rocky-linux-9&epoch=1": {"CVE-2026-1000"},
		"pkg:rpm/redhat/openssl@3.0.7-20.el9?distro=redhat-9&epoch=1":           {"CVE-2026-1000", "CVE-2026-1001"},
		"pkg:apk/alpine/openssl@3.3.1-r0?distro=alpine-3.20":                    {"CVE-2026-1000"},
	} {
		fs, err := vuln.PreviousReleaseFindings(ctx, pool, purl)
		if err != nil {
			t.Fatalf("%s: %v", purl, err)
		}
		var got []string
		for _, f := range fs {
			got = append(got, f.ID)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: the previous release finds %q, want %q (%+v)", purl, got, want, fs)
		}
	}
	// Today's nodes read the same rows without the namespace.
	g := vuln.NewGate(st, nil, vuln.Options{})
	if fs := findings(t, g, "pkg:rpm/rocky-linux/openssl@3.0.7-20.el9?distro=rocky-linux-9&epoch=1"); len(fs) != 1 ||
		fs[0].ID != "CVE-2026-1000" || slices.ContainsFunc(fs[0].Aliases, func(a string) bool { return strings.HasPrefix(a, "trivy:") }) {
		t.Errorf("findings = %+v", fs)
	}
	adv, err := st.GetAdvisory(ctx, "CVE-2026-1001")
	if err != nil || adv.Source != vuln.SourceTrivy || adv.ID != "CVE-2026-1001" || len(adv.Aliases) != 0 || len(adv.Affected) == 0 {
		t.Errorf("advisory = %+v, %v", adv, err)
	}
}

// fakeRegistry serves a Trivy DB artifact the way ghcr.io does: anonymous pulls with a bearer token.
type fakeRegistry struct {
	layer     []byte
	digest    string
	manifests atomic.Int32
	blobs     atomic.Int32
	tokens    atomic.Int32
	corrupt   atomic.Bool
	// challenge, if set, replaces the token challenge's parameters.
	challenge atomic.Pointer[string]
}

// manifest returns the DB's manifest, as the registry serves it.
func (f *fakeRegistry) manifest() []byte {
	b, _ := json.Marshal(map[string]any{"schemaVersion": 2,
		"mediaType":    "application/vnd.oci.image.manifest.v1+json",
		"artifactType": vuln.TrivyDBArtifactType,
		"config":       map[string]any{"mediaType": "application/vnd.oci.empty.v1+json", "digest": "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a", "size": 2},
		"layers": []any{map[string]any{"mediaType": vuln.TrivyDBLayerType, "digest": f.digest, "size": len(f.layer),
			"annotations": map[string]string{"org.opencontainers.image.title": "db.tar.gz"}}}})
	return b
}

func (f *fakeRegistry) setLayer(b []byte) {
	sum := sha256.Sum256(b)
	f.layer, f.digest = b, "sha256:"+hex.EncodeToString(sum[:])
}

func (f *fakeRegistry) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token-elsewhere" {
			http.Redirect(w, r, "/token?"+r.URL.RawQuery, http.StatusFound)
			return
		}
		if r.URL.Path == "/token" {
			f.tokens.Add(1)
			if r.URL.Query().Get("scope") != "repository:aquasecurity/trivy-db:pull" {
				http.Error(w, "bad scope", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"token":"t0k3n"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer t0k3n" {
			params := `realm="http://` + r.Host + `/token",service="registry.example.org",scope="repository:aquasecurity/trivy-db:pull"`
			if c := f.challenge.Load(); c != nil {
				params = strings.ReplaceAll(*c, "HOST", r.Host)
			}
			w.Header().Set("WWW-Authenticate", "Bearer "+params)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/v2/aquasecurity/trivy-db/manifests/"): // any tag or digest
			f.manifests.Add(1)
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(f.manifest())
		case r.URL.Path == "/v2/aquasecurity/trivy-db/blobs/"+f.digest:
			f.blobs.Add(1)
			b := f.layer
			if f.corrupt.Load() {
				b = append(bytes.Clone(b), 0)
			}
			_, _ = w.Write(b)
		default:
			t.Logf("unexpected %s", r.URL)
			http.NotFound(w, r)
		}
	})
}

func TestTrivyDBFromRegistry(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	reg := &fakeRegistry{}
	reg.setLayer(newTrivyFixture().archive(t))
	srv := httptest.NewServer(reg.handler(t))
	defer srv.Close()
	repo := strings.TrimPrefix(srv.URL, "http://") + "/aquasecurity/trivy-db:2"
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, Repository: repo, PlainHTTP: true})
	if changed, err := st.RefreshTrivy(ctx); !changed || err != nil {
		t.Fatalf("refresh = %v, %v", changed, err)
	}
	if changed, err := st.RefreshTrivy(ctx); changed || err != nil {
		t.Fatalf("second refresh = %v, %v", changed, err)
	}
	// The manifest is read each time; the layer only when its digest changed.
	if reg.manifests.Load() != 2 || reg.blobs.Load() != 1 || reg.tokens.Load() != 2 {
		t.Errorf("manifests %d, blobs %d, tokens %d", reg.manifests.Load(), reg.blobs.Load(), reg.tokens.Load())
	}
	if f := trivyFeed(t, st); f.Advisories != 3 || f.Error != "" {
		t.Errorf("feed = %+v", f)
	}

	// A new DB whose download does not match its digest is refused, and the old advisories stay.
	next := newTrivyFixture()
	next.put("amazon linux 2023/curl", "CVE-2026-1001", map[string]any{"FixedVersion": "8.0.0-1.amzn2023"})
	reg.setLayer(next.archive(t))
	reg.corrupt.Store(true)
	if _, err := st.RefreshTrivy(ctx); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Errorf("corrupt layer: %v", err)
	}
	if f := trivyFeed(t, st); f.Advisories != 3 || !strings.Contains(f.Error, "digest") {
		t.Errorf("feed after a corrupt layer = %+v", f)
	}
	reg.corrupt.Store(false)
	if changed, err := st.RefreshTrivy(ctx); !changed || err != nil {
		t.Fatalf("new DB = %v, %v", changed, err)
	}
	if f := trivyFeed(t, st); f.Advisories != 3 || f.Error != "" {
		t.Errorf("feed = %+v", f)
	}
	g := vuln.NewGate(st, nil, vuln.Options{})
	if fs := findings(t, g, "pkg:rpm/amzn/curl@7.0.0-1.amzn2023?distro=amzn-2023"); len(fs) != 1 {
		t.Errorf("curl = %+v", fs)
	}

	// A repository pinned by digest takes only the manifest with that digest.
	host := strings.TrimPrefix(srv.URL, "http://")
	sum := sha256.Sum256(reg.manifest())
	pinned := host + "/aquasecurity/trivy-db@sha256:" + hex.EncodeToString(sum[:])
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, Repository: pinned, PlainHTTP: true})
	if _, err := st.RefreshTrivy(ctx); err != nil {
		t.Errorf("pinned: %v", err)
	}
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, Repository: host + "/aquasecurity/trivy-db@sha256:" + strings.Repeat("ab", 32), PlainHTTP: true})
	if _, err := st.RefreshTrivy(ctx); !errors.Is(err, vuln.ErrInvalidTrivyDB) || !strings.Contains(err.Error(), "manifest digest") {
		t.Errorf("pinned to another manifest: %v", err)
	}

	for _, bad := range []string{"aquasecurity/trivy-db", "registry.example.org/Trivy-DB:2", "registry.example.org/a:b@c",
		"registry.example.org/a@sha256:12"} {
		st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, Repository: bad})
		if _, err := st.RefreshTrivy(ctx); err == nil || !strings.Contains(err.Error(), "repository") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// TestTrivyDBTokenChallenge refuses token challenges that would take the token request elsewhere: parameters that
// are not a realm, service or scope, a token service that redirects, and a registry that redirects from https to
// http.
func TestTrivyDBTokenChallenge(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	reg := &fakeRegistry{}
	reg.setLayer(newTrivyFixture().archive(t))
	srv := httptest.NewServer(reg.handler(t))
	defer srv.Close()
	repo := strings.TrimPrefix(srv.URL, "http://") + "/aquasecurity/trivy-db:2"
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, Repository: repo, PlainHTTP: true})
	for challenge, want := range map[string]string{
		`realm="http://HOST/token",scope="repository:aquasecurity/trivy-db:pull&x=y"`:       "invalid token challenge",
		`realm="http://HOST/token",service="a b"`:                                           "invalid token challenge",
		`realm="http://HOST/token?a=b"`:                                                     "invalid token challenge",
		`realm="http://HOST/` + strings.Repeat("a", 4096) + `"`:                             "invalid token challenge",
		`realm="http://HOST/token-elsewhere",scope="repository:aquasecurity/trivy-db:pull"`: "HTTP 302",
	} {
		reg.challenge.Store(&challenge)
		if _, err := st.RefreshTrivy(ctx); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", challenge, err, want)
		}
	}
	if reg.tokens.Load() != 0 {
		t.Errorf("%d token requests", reg.tokens.Load())
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, srv.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer tlsSrv.Close()
	st.SetTrivyDB(vuln.TrivyDBOptions{Enabled: true, Repository: strings.TrimPrefix(tlsSrv.URL, "https://") + "/aquasecurity/trivy-db:2",
		HTTPClient: tlsSrv.Client()})
	if _, err := st.RefreshTrivy(ctx); err == nil || !strings.Contains(err.Error(), "refused a redirect from https") {
		t.Errorf("https to http: %v", err)
	}
	if reg.manifests.Load() != 0 {
		t.Errorf("%d manifest requests over http", reg.manifests.Load())
	}
}
