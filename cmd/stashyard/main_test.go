// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

func noEnv(string) (string, bool) { return "", false }

func envMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func TestRunCommands(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "no args", args: nil, wantCode: 2, wantStderr: "Usage:"},
		{name: "help", args: []string{"help"}, wantCode: 0, wantStdout: "Usage:"},
		{name: "version", args: []string{"version"}, wantCode: 0, wantStdout: "stashyard dev"},
		{name: "unknown", args: []string{"frobnicate"}, wantCode: 2, wantStderr: `unknown command "frobnicate"`},
		{name: "serve help", args: []string{"serve", "-h"}, wantCode: 0, wantStderr: "-config"},
		{name: "serve bad flag", args: []string{"serve", "--nope"}, wantCode: 1, wantStderr: "not defined"},
		{name: "serve missing config", args: []string{"serve", "-config", "/nonexistent/stashyard.yaml"}, wantCode: 1, wantStderr: "read config file"},
		{name: "serve no database", args: []string{"serve"}, wantCode: 1, wantStderr: "database.url"},
		{name: "migrate no database", args: []string{"migrate"}, wantCode: 1, wantStderr: "database.url"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tt.args, &stdout, &stderr, noEnv)
			if code != tt.wantCode {
				t.Errorf("exit code = %d, want %d (stderr %q)", code, tt.wantCode, stderr.String())
			}
			if !strings.Contains(stdout.String(), tt.wantStdout) {
				t.Errorf("stdout = %q, want it to contain %q", stdout.String(), tt.wantStdout)
			}
			if !strings.Contains(stderr.String(), tt.wantStderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.wantStderr)
			}
		})
	}
}

func TestMigrateCommands(t *testing.T) {
	env := envMap(map[string]string{"STASHYARD_DATABASE_URL": dbtest.URL(t)})
	ctx := context.Background()
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	steps := []struct {
		args       []string
		wantCode   int
		wantStdout string
	}{
		{[]string{"migrate", "status"}, 0, "schema version 0"},
		{[]string{"migrate", "up"}, 0, ""},
		{[]string{"migrate", "status"}, 0, fmt.Sprintf("schema version %d", len(migs))},
		{[]string{"migrate", "down", "1"}, 0, ""},
		{[]string{"migrate", "status"}, 0, "schema version 1"},
		{[]string{"migrate", "up"}, 0, ""},
		{[]string{"migrate", "down", "0"}, 0, ""},
		{[]string{"migrate", "status"}, 0, "schema version 0"},
		{[]string{"migrate", "down", "x"}, 1, ""},
		{[]string{"migrate", "sideways"}, 1, ""},
	}
	for _, s := range steps {
		var stdout, stderr bytes.Buffer
		if code := run(ctx, s.args, &stdout, &stderr, env); code != s.wantCode {
			t.Fatalf("%v: exit %d, want %d (stderr %q)", s.args, code, s.wantCode, stderr.String())
		}
		if !strings.Contains(stdout.String(), s.wantStdout) {
			t.Errorf("%v: stdout %q, want %q", s.args, stdout.String(), s.wantStdout)
		}
	}
}

func TestServeStartsAndStops(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "stashyard.yaml")
	if err := os.WriteFile(path, []byte("server:\n  listen: \"127.0.0.1:0\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := envMap(map[string]string{
		"STASHYARD_CONFIG":       path,
		"STASHYARD_DATABASE_URL": dbtest.URL(t),
		"STASHYARD_STORAGE_PATH": filepath.Join(dir, "data"),
		"STASHYARD_OSV_URL":      "",
	})
	// Stop the node once it listens. Migrations under a loaded test machine can take a while, so the deadline is
	// only a backstop.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var stdout bytes.Buffer
	stderr := &watchWriter{want: `"msg":"listening"`, seen: make(chan struct{})}
	go func() {
		select {
		case <-stderr.seen:
			cancel()
		case <-ctx.Done():
		}
	}()
	if code := run(ctx, []string{"serve"}, &stdout, stderr, env); code != 0 {
		t.Fatalf("serve exit code = %d, stderr %q", code, stderr.String())
	}
	for _, want := range []string{`"msg":"applied migration"`, `"msg":"listening"`, `"msg":"stopped"`} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("logs missing %s:\n%s", want, stderr.String())
		}
	}
}

// watchWriter collects output and closes seen once it contains want.
type watchWriter struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	want string
	seen chan struct{}
	once sync.Once
}

func (w *watchWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	n, err := w.buf.Write(p)
	if strings.Contains(w.buf.String(), w.want) {
		w.once.Do(func() { close(w.seen) })
	}
	return n, err
}

func (w *watchWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestHealth(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer ok.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer bad.Close()
	var out, errb bytes.Buffer
	if code := run(context.Background(), []string{"health", "-url", ok.URL}, &out, &errb, noEnv); code != 0 {
		t.Errorf("healthy = %d %s", code, errb.String())
	}
	if code := run(context.Background(), []string{"health", "-url", bad.URL}, &out, &errb, noEnv); code != 1 {
		t.Errorf("unhealthy = %d", code)
	}
	if code := run(context.Background(), []string{"health", "-url", "http://192.0.2.1:1/readyz"}, &out, &errb, noEnv); code != 1 {
		t.Errorf("unreachable = %d", code)
	}
}

func TestServeListenError(t *testing.T) {
	env := envMap(map[string]string{
		"STASHYARD_DATABASE_URL": "postgres://db.example.org/x",
		"STASHYARD_LISTEN":       "192.0.2.1:1", // TEST-NET-1: not assigned to this host
	})
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"serve"}, &stdout, &stderr, env); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "listen:") {
		t.Errorf("stderr = %q, want listen error", stderr.String())
	}
}
