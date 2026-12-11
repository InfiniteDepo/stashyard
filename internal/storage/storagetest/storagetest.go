// SPDX-License-Identifier: Apache-2.0

// Package storagetest is the conformance suite every storage.Driver must pass. Each driver's tests call Run.
package storagetest

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sort"
	"sync"
	"testing"

	"github.com/infinitedepo/stashyard/internal/storage"
)

// Run runs the conformance suite against d. Each subtest uses keys under a unique prefix, so d may be shared with
// other data, but the suite must not run in parallel with itself on the same prefix.
func Run(t *testing.T, d storage.Driver) {
	t.Helper()
	ctx := context.Background()
	base := "conformance-" + randHex(t, 6)
	key := func(name string) string { return base + "/" + name }

	t.Cleanup(func() {
		_ = d.List(context.Background(), base+"/", func(i storage.Info) error {
			return d.Delete(context.Background(), i.Key)
		})
	})

	t.Run("Ping", func(t *testing.T) {
		if err := d.Ping(ctx); err != nil {
			t.Fatalf("Ping: %v", err)
		}
	})

	t.Run("PutGetStat", func(t *testing.T) {
		data := randBytes(t, 11<<20+17) // spans several parts when drivers use small part sizes
		k := key("put/get")
		n, err := d.Put(ctx, k, bytes.NewReader(data))
		if err != nil {
			t.Fatalf("Put: %v", err)
		}
		if n != int64(len(data)) {
			t.Errorf("Put returned %d bytes, want %d", n, len(data))
		}
		if got := readAll(t, d, k, 0, -1); !bytes.Equal(got, data) {
			t.Fatalf("Get returned %d bytes that differ from the %d written", len(got), len(data))
		}
		info, err := d.Stat(ctx, k)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if info.Size != int64(len(data)) || info.Key != k {
			t.Errorf("Stat = %+v, want key %q size %d", info, k, len(data))
		}
		if info.ModTime.IsZero() {
			t.Error("Stat ModTime is zero")
		}
	})

	t.Run("PutEmpty", func(t *testing.T) {
		k := key("empty")
		if _, err := d.Put(ctx, k, bytes.NewReader(nil)); err != nil {
			t.Fatalf("Put: %v", err)
		}
		if got := readAll(t, d, k, 0, -1); len(got) != 0 {
			t.Errorf("Get empty object returned %d bytes", len(got))
		}
	})

	t.Run("PutOverwrite", func(t *testing.T) {
		k := key("overwrite")
		mustPut(t, d, k, []byte("first version"))
		mustPut(t, d, k, []byte("second"))
		if got := string(readAll(t, d, k, 0, -1)); got != "second" {
			t.Errorf("after overwrite Get = %q", got)
		}
	})

	t.Run("PutReaderErrorLeavesNothing", func(t *testing.T) {
		k := key("failed-put")
		r := io.MultiReader(bytes.NewReader(randBytes(t, 1024)), errReader{})
		if _, err := d.Put(ctx, k, r); err == nil {
			t.Fatal("Put with a failing reader should fail")
		}
		if _, err := d.Stat(ctx, k); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("after a failed Put, Stat error = %v, want ErrNotFound", err)
		}
	})

	t.Run("Ranges", func(t *testing.T) {
		data := []byte("0123456789abcdef")
		k := key("ranges")
		mustPut(t, d, k, data)
		cases := []struct {
			off, n int64
			want   string
		}{
			{0, -1, "0123456789abcdef"},
			{10, -1, "abcdef"},
			{2, 3, "234"},
			{0, 16, "0123456789abcdef"},
			{15, 1, "f"},
		}
		for _, c := range cases {
			if got := string(readAll(t, d, k, c.off, c.n)); got != c.want {
				t.Errorf("Get(%d, %d) = %q, want %q", c.off, c.n, got, c.want)
			}
		}
	})

	t.Run("NotFound", func(t *testing.T) {
		k := key("missing")
		if _, err := d.Stat(ctx, k); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("Stat missing: %v, want ErrNotFound", err)
		}
		if _, err := d.Get(ctx, k, 0, -1); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("Get missing: %v, want ErrNotFound", err)
		}
		if err := d.Delete(ctx, k); err != nil {
			t.Errorf("Delete missing: %v, want nil", err)
		}
		if err := d.Move(ctx, k, key("missing-dst")); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("Move missing: %v, want ErrNotFound", err)
		}
	})

	t.Run("Delete", func(t *testing.T) {
		k := key("delete/me")
		mustPut(t, d, k, []byte("x"))
		if err := d.Delete(ctx, k); err != nil {
			t.Fatalf("Delete: %v", err)
		}
		if _, err := d.Stat(ctx, k); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("Stat after Delete: %v, want ErrNotFound", err)
		}
	})

	t.Run("Move", func(t *testing.T) {
		src, dst := key("move/src"), key("move/nested/dst")
		data := randBytes(t, 70000)
		mustPut(t, d, src, data)
		mustPut(t, d, dst, []byte("old"))
		if err := d.Move(ctx, src, dst); err != nil {
			t.Fatalf("Move: %v", err)
		}
		if got := readAll(t, d, dst, 0, -1); !bytes.Equal(got, data) {
			t.Error("Move destination content differs")
		}
		if _, err := d.Stat(ctx, src); !errors.Is(err, storage.ErrNotFound) {
			t.Errorf("Move source still exists: %v", err)
		}
	})

	t.Run("List", func(t *testing.T) {
		want := []string{key("list/a"), key("list/b/c"), key("list/b/d")}
		for _, k := range want {
			mustPut(t, d, k, []byte(k))
		}
		mustPut(t, d, key("listother/x"), []byte("x"))

		var got []string
		err := d.List(ctx, key("list/"), func(i storage.Info) error {
			got = append(got, i.Key)
			if i.Size != int64(len(i.Key)) {
				t.Errorf("List %s size = %d, want %d", i.Key, i.Size, len(i.Key))
			}
			return nil
		})
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		sort.Strings(got)
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("List = %v, want %v", got, want)
		}

		stop := errors.New("stop")
		calls := 0
		err = d.List(ctx, key("list/"), func(storage.Info) error { calls++; return stop })
		if !errors.Is(err, stop) || calls != 1 {
			t.Errorf("List with stopping callback: err %v after %d calls", err, calls)
		}

		calls = 0
		if err := d.List(ctx, key("nothing-here/"), func(storage.Info) error { calls++; return nil }); err != nil || calls != 0 {
			t.Errorf("List of empty prefix: err %v, %d calls", err, calls)
		}
	})

	t.Run("InvalidKeys", func(t *testing.T) {
		for _, k := range []string{"", "../escape", "a//b", "/abs"} {
			if _, err := d.Put(ctx, k, bytes.NewReader(nil)); err == nil {
				t.Errorf("Put(%q) should fail", k)
			}
			if _, err := d.Stat(ctx, k); err == nil {
				t.Errorf("Stat(%q) should fail", k)
			}
		}
	})

	t.Run("ConcurrentPutsSameKey", func(t *testing.T) {
		k := key("concurrent")
		versions := make([][]byte, 8)
		for i := range versions {
			versions[i] = bytes.Repeat([]byte{byte('a' + i)}, 100000)
		}
		var wg sync.WaitGroup
		for _, v := range versions {
			wg.Go(func() {
				if _, err := d.Put(ctx, k, bytes.NewReader(v)); err != nil {
					t.Errorf("concurrent Put: %v", err)
				}
			})
		}
		wg.Wait()
		got := readAll(t, d, k, 0, -1)
		for _, v := range versions {
			if bytes.Equal(got, v) {
				return
			}
		}
		t.Error("after concurrent Puts the object is not one of the written versions (torn write)")
	})
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("injected read failure") }

func mustPut(t *testing.T, d storage.Driver, k string, data []byte) {
	t.Helper()
	if _, err := d.Put(context.Background(), k, bytes.NewReader(data)); err != nil {
		t.Fatalf("Put %s: %v", k, err)
	}
}

func readAll(t *testing.T, d storage.Driver, k string, off, n int64) []byte {
	t.Helper()
	rc, err := d.Get(context.Background(), k, off, n)
	if err != nil {
		t.Fatalf("Get %s: %v", k, err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read %s: %v", k, err)
	}
	return b
}

func randBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func randHex(t *testing.T, n int) string {
	return fmt.Sprintf("%x", randBytes(t, n))
}
