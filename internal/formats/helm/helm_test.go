// SPDX-License-Identifier: Apache-2.0

package helm

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"slices"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func tgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

func TestSplitFile(t *testing.T) {
	for base, want := range map[string][][2]string{
		"nginx-1.2.3":          {{"nginx", "1.2.3"}},
		"my-app-v2-1.0.0":      {{"my-app-v2", "1.0.0"}},
		"cert-manager-v1.16":   nil,
		"a-1.0.0-rc.1":         {{"a", "1.0.0-rc.1"}},
		"x-1.0.0-1.0.0":        {{"x", "1.0.0-1.0.0"}, {"x-1.0.0", "1.0.0"}},
		"cert-manager-v1.16.1": {{"cert-manager", "v1.16.1"}},
	} {
		if got := splitFile(base); !slices.Equal(got, want) {
			t.Errorf("splitFile(%q) = %v, want %v", base, got, want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	want := []string{"0.9", "1.0.0-rc.1", "v1.0.0", "1.2.0", "v1.10.0"}
	got := []string{"v1.10.0", "1.2.0", "0.9", "v1.0.0", "1.0.0-rc.1"}
	slices.SortFunc(got, compareVersions)
	if !slices.Equal(got, want) {
		t.Errorf("sorted = %v", got)
	}
}

func TestReadChart(t *testing.T) {
	good := tgz(t, map[string]string{"web/Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.2.3\ndescription: A web app\n" +
		"dependencies:\n- name: db\n  version: ~1.0\n  repository: https://charts.example.org\n", "web/values.yaml": "a: 1\n"})
	c, err := readChart(bytes.NewReader(good))
	if err != nil || c["name"] != "web" || c["version"] != "1.2.3" || c["description"] != "A web app" {
		t.Fatalf("readChart = %v, %v", c, err)
	}
	for name, files := range map[string]map[string]string{
		"no Chart.yaml":   {"web/values.yaml": "a: 1\n"},
		"two folders":     {"web/Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.0.0\n", "other/x": ""},
		"folder mismatch": {"site/Chart.yaml": "apiVersion: v2\nname: web\nversion: 1.0.0\n"},
		"bad version":     {"web/Chart.yaml": "apiVersion: v2\nname: web\nversion: latest\n"},
		"bad apiVersion":  {"web/Chart.yaml": "apiVersion: v9\nname: web\nversion: 1.0.0\n"},
	} {
		if _, err := readChart(bytes.NewReader(tgz(t, files))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPlanCleanupKeepsVersionsWhole(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old, recent := now.AddDate(0, -3, 0), now.AddDate(0, 0, -1)
	var items []cleanup.Item
	add := func(p string, used time.Time) {
		items = append(items, cleanup.Item{ID: int64(len(items) + 1), Path: p, Size: 10, Updated: old, LastDownloaded: &used})
	}
	add("web/web-1.0.0.tgz", old)
	add("web/web-1.0.0.tgz.prov", recent)
	add("web/web-2.0.0.tgz", recent)
	add("web/web-2.0.0.tgz.prov", old)
	add("_helm/index.yaml", old)
	p := &repo.CleanupPolicy{Rules: []repo.CleanupRule{{Paths: []string{"**"}, Action: repo.CleanupDelete,
		NotDownloadedFor: repo.Period(30 * 24 * time.Hour), AllowDeleteLatest: true}}}
	plan := planCleanup(p, items, map[int64]string{5: "registryMetadata"}, now)
	var got []string
	for _, c := range plan.Delete {
		got = append(got, c.Path)
	}
	if want := []string{"web/web-1.0.0.tgz", "web/web-1.0.0.tgz.prov"}; !slices.Equal(got, want) {
		t.Errorf("delete = %v, want %v", got, want)
	}
}

func TestReadChartCapsUnpackedSize(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: "web/big", Mode: 0o644, Size: maxDecompressed + 1})
	_, _ = tw.Write(make([]byte, maxDecompressed+1)) // zeros: a tiny archive
	body := "apiVersion: v2\nname: web\nversion: 1.0.0\n"
	_ = tw.WriteHeader(&tar.Header{Name: "web/Chart.yaml", Mode: 0o644, Size: int64(len(body))})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	_ = zw.Close()
	if _, err := readChart(bytes.NewReader(buf.Bytes())); err == nil {
		t.Error("a chart over the unpacked limit was accepted")
	}
}
