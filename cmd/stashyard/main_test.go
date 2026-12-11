// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func noEnv(string) (string, bool) { return "", false }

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
		{name: "serve extra args", args: []string{"serve", "extra"}, wantCode: 1, wantStderr: "unexpected arguments"},
		{name: "serve bad flag", args: []string{"serve", "--nope"}, wantCode: 1, wantStderr: "not defined"},
		{name: "serve missing config", args: []string{"serve", "-config", "/nonexistent/stashyard.yaml"}, wantCode: 1, wantStderr: "read config file"},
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

func TestServeStartsAndStops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stashyard.yaml")
	if err := os.WriteFile(path, []byte("server:\n  listen: \"127.0.0.1:0\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := func(k string) (string, bool) {
		if k == "STASHYARD_CONFIG" {
			return path, true
		}
		return "", false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	var stdout, stderr bytes.Buffer
	if code := run(ctx, []string{"serve"}, &stdout, &stderr, env); code != 0 {
		t.Fatalf("serve exit code = %d, stderr %q", code, stderr.String())
	}
	for _, want := range []string{`"msg":"listening"`, `"msg":"stopped"`} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("logs %q missing %s", stderr.String(), want)
		}
	}
}

func TestServeListenError(t *testing.T) {
	env := func(k string) (string, bool) {
		if k == "STASHYARD_LISTEN" {
			return "192.0.2.1:1", true // TEST-NET-1: not assigned to this host
		}
		return "", false
	}
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"serve"}, &stdout, &stderr, env); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "listen:") {
		t.Errorf("stderr = %q, want listen error", stderr.String())
	}
}
