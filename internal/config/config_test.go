// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) LookupEnv {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "stashyard.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := Load("", env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg != Default() {
		t.Errorf("Load() = %+v, want defaults %+v", cfg, Default())
	}
}

func TestLoadFileThenEnv(t *testing.T) {
	path := writeFile(t, `
server:
  listen: "127.0.0.1:9000"
  shutdownTimeout: 5s
log:
  level: debug
  format: text
`)
	cfg, err := Load(path, env(map[string]string{
		"STASHYARD_LOG_LEVEL":           "warn",
		"STASHYARD_READ_HEADER_TIMEOUT": "2s",
	}))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{
		Server: Server{Listen: "127.0.0.1:9000", ShutdownTimeout: 5 * time.Second, ReadHeaderTimeout: 2 * time.Second},
		Log:    Log{Level: "warn", Format: "text"},
	}
	if cfg != want {
		t.Errorf("Load() = %+v, want %+v", cfg, want)
	}
}

func TestLoadEmptyFile(t *testing.T) {
	cfg, err := Load(writeFile(t, ""), env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg != Default() {
		t.Errorf("empty file should give defaults, got %+v", cfg)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		env     map[string]string
		wantErr string
	}{
		{name: "unknown key", file: "server:\n  lisen: ':1'\n", wantErr: "lisen"},
		{name: "bad yaml", file: "server: [", wantErr: "parse config file"},
		{name: "bad duration env", env: map[string]string{"STASHYARD_SHUTDOWN_TIMEOUT": "soon"}, wantErr: "STASHYARD_SHUTDOWN_TIMEOUT"},
		{name: "bad listen", env: map[string]string{"STASHYARD_LISTEN": "8080"}, wantErr: "server.listen"},
		{name: "bad level", env: map[string]string{"STASHYARD_LOG_LEVEL": "loud"}, wantErr: "log.level"},
		{name: "bad format", env: map[string]string{"STASHYARD_LOG_FORMAT": "xml"}, wantErr: "log.format"},
		{name: "zero timeout", file: "server:\n  shutdownTimeout: 0s\n  readHeaderTimeout: -1s\n", wantErr: "shutdownTimeout must be positive"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := ""
			if tt.file != "" {
				path = writeFile(t, tt.file)
			}
			_, err := Load(path, env(tt.env))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Load() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), env(nil))
	if err == nil || !strings.Contains(err.Error(), "read config file") {
		t.Fatalf("Load() error = %v, want read error", err)
	}
}

func TestLoadUsesOSEnvWhenNil(t *testing.T) {
	t.Setenv("STASHYARD_LISTEN", ":9999")
	cfg, err := Load("", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != ":9999" {
		t.Errorf("Listen = %q, want :9999", cfg.Server.Listen)
	}
}
