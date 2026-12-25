// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"reflect"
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

// base is the minimum environment for a valid config.
func base(extra map[string]string) LookupEnv {
	m := map[string]string{"STASHYARD_DATABASE_URL": "postgres://db.example.org/stashyard"}
	for k, v := range extra {
		m[k] = v
	}
	return env(m)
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
	cfg, err := Load("", base(nil))
	if err != nil {
		t.Fatal(err)
	}
	want := Default()
	want.Database.URL = "postgres://db.example.org/stashyard"
	want.Node.ID = cfg.Node.ID
	if !reflect.DeepEqual(cfg, want) {
		t.Errorf("Load() = %+v, want defaults %+v", cfg, want)
	}
	if cfg.Node.ID == "" {
		t.Error("node id should default to hostname-pid")
	}
}

func TestLoadFileThenEnv(t *testing.T) {
	path := writeFile(t, `
node:
  id: node-1
server:
  listen: "127.0.0.1:9000"
  shutdownTimeout: 5s
log:
  level: debug
  format: text
database:
  url: postgres://file.example.org/db
  maxConns: 10
storage:
  type: s3
  s3:
    bucket: artifacts
    endpoint: https://s3.example.org
    usePathStyle: true
gc:
  grace: 48h
`)
	secretFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(secretFile, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, env(map[string]string{
		"STASHYARD_LOG_LEVEL":                 "warn",
		"STASHYARD_READ_HEADER_TIMEOUT":       "2s",
		"STASHYARD_BOOTSTRAP_TOKEN_FILE":      secretFile,
		"STASHYARD_S3_USE_PATH_STYLE":         "false",
		"STASHYARD_JOBS_WORKERS":              "8",
		"STASHYARD_DATABASE_MAX_CONNS":        "64",
		"STASHYARD_DATABASE_TCP_USER_TIMEOUT": "30s",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Node.ID != "node-1" || cfg.Server.Listen != "127.0.0.1:9000" || cfg.Server.ShutdownTimeout != 5*time.Second ||
		cfg.Server.ReadHeaderTimeout != 2*time.Second || cfg.Log.Level != "warn" || cfg.Log.Format != "text" {
		t.Errorf("server/log = %+v %+v", cfg.Server, cfg.Log)
	}
	if cfg.Database.URL != "postgres://file.example.org/db" || cfg.Database.MaxConns != 64 || cfg.Database.TCPUserTimeout != 30*time.Second {
		t.Errorf("database = %+v", cfg.Database)
	}
	if cfg.Storage.Type != "s3" || cfg.Storage.S3.Bucket != "artifacts" || cfg.Storage.S3.UsePathStyle {
		t.Errorf("storage = %+v", cfg.Storage)
	}
	if cfg.Auth.BootstrapToken != "from-file" {
		t.Errorf("token from file = %q", cfg.Auth.BootstrapToken)
	}
	if cfg.GC.Grace != 48*time.Hour || cfg.Jobs.Workers != 8 {
		t.Errorf("gc/jobs = %+v %+v", cfg.GC, cfg.Jobs)
	}
}

func TestLoadEmptyFile(t *testing.T) {
	if _, err := Load(writeFile(t, ""), base(nil)); err != nil {
		t.Fatal(err)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		env     map[string]string
		noDB    bool
		wantErr string
	}{
		{name: "unknown key", file: "server:\n  lisen: ':1'\n", wantErr: "lisen"},
		{name: "bad yaml", file: "server: [", wantErr: "parse config file"},
		{name: "unknown token key", file: "auth:\n  tokens:\n    maxLife: 1d\n", wantErr: "maxLife"},
		{name: "bad token lifetime", file: "auth:\n  tokens:\n    maxLifetime: forever\n", wantErr: "forever"},
		{name: "bad token bool", file: "auth:\n  tokens:\n    allowNonExpiring: maybe\n", wantErr: "allowNonExpiring"},
		{name: "tokens not a mapping", file: "auth:\n  tokens: 1d\n", wantErr: "mapping"},
		{name: "bad duration env", env: map[string]string{"STASHYARD_SHUTDOWN_TIMEOUT": "soon"}, wantErr: "STASHYARD_SHUTDOWN_TIMEOUT"},
		{name: "bad listen", env: map[string]string{"STASHYARD_LISTEN": "8080"}, wantErr: "server.listen"},
		{name: "bad level", env: map[string]string{"STASHYARD_LOG_LEVEL": "loud"}, wantErr: "log.level"},
		{name: "bad format", env: map[string]string{"STASHYARD_LOG_FORMAT": "xml"}, wantErr: "log.format"},
		{name: "zero timeout", file: "server:\n  shutdownTimeout: 0s\n  readHeaderTimeout: -1s\n", wantErr: "shutdownTimeout must be positive"},
		{name: "no database", noDB: true, wantErr: "database.url"},
		{name: "bad storage", env: map[string]string{"STASHYARD_STORAGE_TYPE": "tape"}, wantErr: "storage.type"},
		{name: "fs no path", env: map[string]string{"STASHYARD_STORAGE_PATH": ""}, wantErr: "filesystem.path"},
		{name: "s3 no bucket", env: map[string]string{"STASHYARD_STORAGE_TYPE": "s3"}, wantErr: "s3.bucket"},
		{name: "azure incomplete", env: map[string]string{"STASHYARD_STORAGE_TYPE": "azure"}, wantErr: "azure.container"},
		{name: "short grace", env: map[string]string{"STASHYARD_GC_GRACE": "1m"}, wantErr: "gc.grace"},
		{name: "no workers", env: map[string]string{"STASHYARD_JOBS_WORKERS": "0"}, wantErr: "jobs.workers"},
		{name: "bad int", env: map[string]string{"STASHYARD_JOBS_WORKERS": "many"}, wantErr: "not an integer"},
		{name: "short tcp user timeout", env: map[string]string{"STASHYARD_DATABASE_TCP_USER_TIMEOUT": "500ms"}, wantErr: "database.tcpUserTimeout"},
		{name: "bad max conns", env: map[string]string{"STASHYARD_DATABASE_MAX_CONNS": "x"}, wantErr: "DATABASE_MAX_CONNS"},
		{name: "bad bool", env: map[string]string{"STASHYARD_DATABASE_AUTO_MIGRATE": "maybe"}, wantErr: "not a boolean"},
		{name: "remote", env: map[string]string{"STASHYARD_REMOTE_ATTEMPTS": "0"}, wantErr: "remote.attempts"},
		{name: "zero LFS object size", env: map[string]string{"STASHYARD_REMOTE_MAX_LFS_OBJECT_SIZE": "0"}, wantErr: "remote.maxLFSObjectSize"},
		{name: "bad LFS object size", env: map[string]string{"STASHYARD_REMOTE_MAX_LFS_OBJECT_SIZE": "big"}, wantErr: "REMOTE_MAX_LFS_OBJECT_SIZE"},
		{name: "small pod unpack cap", env: map[string]string{"STASHYARD_FORMATS_COCOAPODS_MAX_UNPACKED_SIZE": "1KiB"}, wantErr: "formats.cocoapods.maxUnpackedSize"},
		{name: "archive scans without trivy", env: map[string]string{"STASHYARD_TRIVY_SCAN_ARCHIVES": "true"}, wantErr: "archives.enabled needs vulnerabilities.trivy.path"},
		{name: "bad archive size", env: map[string]string{"STASHYARD_TRIVY_ARCHIVE_MAX_SIZE": "huge"}, wantErr: "TRIVY_ARCHIVE_MAX_SIZE"},
		{name: "zero archive files", env: map[string]string{"STASHYARD_TRIVY_PATH": "/usr/local/bin/trivy", "STASHYARD_TRIVY_SCAN_ARCHIVES": "1", "STASHYARD_TRIVY_ARCHIVE_MAX_FILES": "0"}, wantErr: "archives: maxSize, maxExtractedSize and maxFiles"},
		{name: "blob cache without size", env: map[string]string{"STASHYARD_BLOB_CACHE_PATH": "/var/cache/stashyard"}, wantErr: "storage.cache.maxSize"},
		{name: "bad blob cache size", env: map[string]string{"STASHYARD_BLOB_CACHE_MAX_SIZE": "lots"}, wantErr: "BLOB_CACHE_MAX_SIZE"},
		{name: "bad checksum rate", env: map[string]string{"STASHYARD_BLOB_CHECKSUMS_BYTES_PER_SECOND": "fast"}, wantErr: "BLOB_CHECKSUMS_BYTES_PER_SECOND"},
		{name: "slow checksum rate", env: map[string]string{"STASHYARD_BLOB_CHECKSUMS_BYTES_PER_SECOND": "1KiB"}, wantErr: "blob.checksums.bytesPerSecond"},
		{name: "short checksum interval", env: map[string]string{"STASHYARD_BLOB_CHECKSUMS_INTERVAL": "1s"}, wantErr: "blob.checksums.interval"},
		{name: "no checksum budget", env: map[string]string{"STASHYARD_BLOB_CHECKSUMS_BUDGET": "0s"}, wantErr: "blob.checksums.budget"},
		{name: "bad checksum switch", env: map[string]string{"STASHYARD_BLOB_CHECKSUMS_ENABLED": "maybe"}, wantErr: "BLOB_CHECKSUMS_ENABLED"},
		{name: "bad blob cache size in file", file: "storage:\n  cache:\n    maxSize: lots\n", wantErr: "lots"},
		{name: "blob cache inside storage", env: map[string]string{"STASHYARD_STORAGE_PATH": "/data", "STASHYARD_BLOB_CACHE_PATH": "/data/cache", "STASHYARD_BLOB_CACHE_MAX_SIZE": "1GiB"}, wantErr: "outside storage.filesystem.path"},
		{name: "storage inside blob cache", env: map[string]string{"STASHYARD_STORAGE_PATH": "/data/objects", "STASHYARD_BLOB_CACHE_PATH": "/data", "STASHYARD_BLOB_CACHE_MAX_SIZE": "1GiB"}, wantErr: "outside storage.filesystem.path"},
		{name: "both file and value", env: map[string]string{"STASHYARD_SECRETS_KEY": "a", "STASHYARD_SECRETS_KEY_FILE": "/x"}, wantErr: "not both"},
		{name: "missing secret file", env: map[string]string{"STASHYARD_SECRETS_KEY_FILE": "/nonexistent/key"}, wantErr: "SECRETS_KEY_FILE"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := ""
			if tt.file != "" {
				path = writeFile(t, tt.file)
			}
			lookup := base(tt.env)
			if tt.noDB {
				lookup = env(tt.env)
			}
			_, err := Load(path, lookup)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("Load() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestLoadTokenPolicyDays(t *testing.T) {
	cfg, err := Load(writeFile(t, "auth:\n  tokens:\n    maxLifetime: 730d\n    allowNonExpiring: true\n"), base(nil))
	if err != nil {
		t.Fatal(err)
	}
	day := 24 * time.Hour
	if p := cfg.Auth.Tokens; p.MaxLifetime != 730*day || p.DefaultLifetime != 90*day || !p.AllowNonExpiring ||
		p.SSOInactivityLimit != 90*day {
		t.Fatalf("tokens = %+v", p)
	}
	// The SSO inactivity limit defaults to 90 days; 0 turns it off, in the file or the environment.
	cfg, err = Load(writeFile(t, "auth:\n  tokens:\n    ssoInactivityLimit: 0\n"), base(nil))
	if err != nil || cfg.Auth.Tokens.SSOInactivityLimit != 0 {
		t.Fatalf("ssoInactivityLimit 0: %v %v", cfg.Auth.Tokens.SSOInactivityLimit, err)
	}
	cfg, err = Load("", base(map[string]string{"STASHYARD_TOKEN_SSO_INACTIVITY_LIMIT": "30d"}))
	if err != nil || cfg.Auth.Tokens.SSOInactivityLimit != 30*day {
		t.Fatalf("env: %v %v", cfg.Auth.Tokens.SSOInactivityLimit, err)
	}
	if _, err := Load(writeFile(t, "auth:\n  tokens:\n    ssoInactivityLimit: 10m\n"), base(nil)); err == nil {
		t.Error("a 10m inactivity limit was accepted")
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), base(nil))
	if err == nil || !strings.Contains(err.Error(), "read config file") {
		t.Fatalf("Load() error = %v, want read error", err)
	}
}

func TestLoadUsesOSEnvWhenNil(t *testing.T) {
	t.Setenv("STASHYARD_LISTEN", ":9999")
	t.Setenv("STASHYARD_DATABASE_URL", "postgres://db.example.org/x")
	cfg, err := Load("", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Listen != ":9999" {
		t.Errorf("Listen = %q, want :9999", cfg.Server.Listen)
	}
}

func TestAzureValid(t *testing.T) {
	_, err := Load("", base(map[string]string{
		"STASHYARD_STORAGE_TYPE":           "azure",
		"STASHYARD_AZURE_CONTAINER":        "artifacts",
		"STASHYARD_AZURE_ACCOUNT_URL":      "https://account.blob.core.windows.net",
		"STASHYARD_AZURE_CREATE_CONTAINER": "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
}

func TestLDAPSMTPAndEntraEnv(t *testing.T) {
	cfg, err := Load("", base(map[string]string{
		"STASHYARD_LDAP_URL":            "ldap://ldap.example.org",
		"STASHYARD_LDAP_START_TLS":      "true",
		"STASHYARD_LDAP_BIND_DN":        "cn=stashyard,dc=example,dc=org",
		"STASHYARD_LDAP_BIND_PASSWORD":  "bind-secret",
		"STASHYARD_LDAP_USER_BASE_DN":   "ou=people,dc=example,dc=org",
		"STASHYARD_LDAP_USER_FILTER":    "(&(objectClass=user)(sAMAccountName={username}))",
		"STASHYARD_LDAP_GROUP_BASE_DN":  "ou=groups,dc=example,dc=org",
		"STASHYARD_LDAP_GROUP_FILTER":   "(member:1.2.840.113556.1.4.1941:={dn})",
		"STASHYARD_SMTP_HOST":           "smtp.example.org",
		"STASHYARD_SMTP_PORT":           "465",
		"STASHYARD_SMTP_TLS":            "tls",
		"STASHYARD_SMTP_FROM":           "Stashyard <stashyard@example.org>",
		"STASHYARD_DATABASE_ENTRA_AUTH": "true",
	}))
	if err != nil {
		t.Fatal(err)
	}
	l := cfg.Auth.LDAP
	if !l.StartTLS || l.BindPassword != "bind-secret" || l.GroupBaseDN != "ou=groups,dc=example,dc=org" ||
		!strings.Contains(l.UserFilter, "sAMAccountName") {
		t.Errorf("ldap = %+v", l)
	}
	if cfg.SMTP.Port != 465 || cfg.SMTP.TLS != "tls" || cfg.SMTP.Host != "smtp.example.org" || !cfg.Database.EntraAuth {
		t.Errorf("smtp = %+v, entra = %v", cfg.SMTP, cfg.Database.EntraAuth)
	}

	_, err = Load("", base(map[string]string{"STASHYARD_SMTP_HOST": "smtp.example.org", "STASHYARD_SMTP_PORT": "x"}))
	if err == nil || !strings.Contains(err.Error(), "SMTP_PORT") {
		t.Errorf("bad port: %v", err)
	}
	// Plain ldap:// needs startTLS or an explicit allowInsecure.
	_, err = Load("", base(map[string]string{"STASHYARD_LDAP_URL": "ldap://ldap.example.org", "STASHYARD_LDAP_USER_BASE_DN": "dc=example,dc=org"}))
	if err == nil || !strings.Contains(err.Error(), "clear text") {
		t.Errorf("ldap:// without startTLS: %v", err)
	}
	cfg, err = Load("", base(map[string]string{"STASHYARD_LDAP_URL": "ldap://ldap.example.org",
		"STASHYARD_LDAP_USER_BASE_DN": "dc=example,dc=org", "STASHYARD_LDAP_ALLOW_INSECURE": "true"}))
	if err != nil || !cfg.Auth.LDAP.AllowInsecure {
		t.Errorf("allowInsecure: %v", err)
	}
	_, err = Load("", base(map[string]string{"STASHYARD_LDAP_URL": "http://ldap.example.org", "STASHYARD_SMTP_HOST": "smtp.example.org"}))
	if err == nil || !strings.Contains(err.Error(), "auth.ldap.url") || !strings.Contains(err.Error(), "smtp.from") {
		t.Errorf("invalid ldap and smtp: %v", err)
	}
}

func TestTrivyArchives(t *testing.T) {
	cfg, err := Load("", base(nil))
	if err != nil {
		t.Fatal(err)
	}
	if ar := cfg.Vulnerabilities.Trivy.Archives; ar.Enabled || ar.MaxSize != 512<<20 || ar.MaxExtractedSize != 2<<30 || ar.MaxFiles != 100000 {
		t.Errorf("defaults = %+v", ar)
	}
	cfg, err = Load(writeFile(t, "vulnerabilities:\n  trivy:\n    path: /usr/local/bin/trivy\n    archives:\n      enabled: true\n      maxSize: 1048576\n"),
		base(map[string]string{"STASHYARD_TRIVY_ARCHIVE_MAX_EXTRACTED_SIZE": "1GiB", "STASHYARD_TRIVY_ARCHIVE_MAX_FILES": "500"}))
	if err != nil {
		t.Fatal(err)
	}
	if ar := cfg.Vulnerabilities.Trivy.Archives; !ar.Enabled || ar.MaxSize != 1<<20 || ar.MaxExtractedSize != 1<<30 || ar.MaxFiles != 500 {
		t.Errorf("configured = %+v", ar)
	}
}

func TestTrivyDB(t *testing.T) {
	cfg, err := Load("", base(nil))
	if err != nil {
		t.Fatal(err)
	}
	if d := cfg.Vulnerabilities.TrivyDB; d.Enabled || d.Repository != "ghcr.io/aquasecurity/trivy-db:2" ||
		strings.Join(d.Distributions, ",") != "redhat,amazon,sles,opensuse-leap" {
		t.Errorf("defaults = %+v", d)
	}
	cfg, err = Load(writeFile(t, "vulnerabilities:\n  trivyDB:\n    enabled: true\n    distributions: [redhat, rocky]\n"),
		base(map[string]string{"STASHYARD_TRIVY_DB_REPOSITORY": "registry.example.org/ghcr/aquasecurity/trivy-db:2",
			"STASHYARD_TRIVY_DB_PLAIN_HTTP": "true", "STASHYARD_TRIVY_DB_USERNAME": "mirror"}))
	if err != nil {
		t.Fatal(err)
	}
	if d := cfg.Vulnerabilities.TrivyDB; !d.Enabled || !d.PlainHTTP || d.Username != "mirror" ||
		d.Repository != "registry.example.org/ghcr/aquasecurity/trivy-db:2" || strings.Join(d.Distributions, ",") != "redhat,rocky" {
		t.Errorf("configured = %+v", d)
	}
	for env, want := range map[string]string{
		"STASHYARD_TRIVY_DB_DISTRIBUTIONS": "fedora",
		"STASHYARD_TRIVY_DB_REPOSITORY":    "trivy-db",
		"STASHYARD_TRIVY_DB_URL":           "https://example.org/db.tar.gz",
	} {
		if _, err := Load("", base(map[string]string{"STASHYARD_TRIVY_DB_ENABLED": "true", env: map[string]string{
			"STASHYARD_TRIVY_DB_DISTRIBUTIONS": "redhat,fedora", "STASHYARD_TRIVY_DB_REPOSITORY": "trivy-db",
			"STASHYARD_TRIVY_DB_URL": "https://example.org/db.tar.gz"}[env]})); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", env, err)
		}
	}
	// Uploads only: no repository, no url.
	cfg, err = Load(writeFile(t, "vulnerabilities:\n  trivyDB:\n    enabled: true\n    repository: \"\"\n"), base(nil))
	if err != nil || cfg.Vulnerabilities.TrivyDB.Repository != "" {
		t.Errorf("uploads only: %+v, %v", cfg.Vulnerabilities.TrivyDB, err)
	}
	if _, err := Load("", base(map[string]string{"STASHYARD_OSV_FEEDS": "npm,Trivy"})); err == nil {
		t.Error("an OSV feed named Trivy was accepted")
	}
}

// TestServerTiming: server.serverTiming is off by default, and on from the file or STASHYARD_SERVER_TIMING.
func TestServerTiming(t *testing.T) {
	cfg, err := Load("", base(nil))
	if err != nil || cfg.Server.ServerTiming {
		t.Fatalf("default: %v, %v", cfg.Server.ServerTiming, err)
	}
	cfg, err = Load(writeFile(t, "server:\n  serverTiming: true\n"), base(nil))
	if err != nil || !cfg.Server.ServerTiming {
		t.Errorf("from the file: %v, %v", cfg.Server.ServerTiming, err)
	}
	cfg, err = Load("", base(map[string]string{"STASHYARD_SERVER_TIMING": "true"}))
	if err != nil || !cfg.Server.ServerTiming {
		t.Errorf("from the environment: %v, %v", cfg.Server.ServerTiming, err)
	}
}

func TestBlobCache(t *testing.T) {
	cfg, err := Load("", base(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.Cache.Path != "" {
		t.Errorf("blob cache on by default: %+v", cfg.Storage.Cache)
	}
	cfg, err = Load(writeFile(t, "storage:\n  filesystem:\n    path: /data\n  cache:\n    path: /data-cache\n    maxSize: 10GiB\n"), base(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.Cache.Path != "/data-cache" || cfg.Storage.Cache.MaxSize != 10<<30 {
		t.Errorf("from file: %+v", cfg.Storage.Cache)
	}
	cfg, err = Load(writeFile(t, "storage:\n  cache:\n    path: /c\n    maxSize: 1048576\n"), base(map[string]string{
		"STASHYARD_BLOB_CACHE_PATH": "/var/cache/stashyard", "STASHYARD_BLOB_CACHE_MAX_SIZE": "500MB",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Storage.Cache.Path != "/var/cache/stashyard" || cfg.Storage.Cache.MaxSize != 500e6 {
		t.Errorf("from env: %+v", cfg.Storage.Cache)
	}
	// With object storage, any local path will do.
	if _, err := Load("", base(map[string]string{
		"STASHYARD_STORAGE_TYPE": "s3", "STASHYARD_S3_BUCKET": "artifacts",
		"STASHYARD_STORAGE_PATH": "/data", "STASHYARD_BLOB_CACHE_PATH": "/data/cache", "STASHYARD_BLOB_CACHE_MAX_SIZE": "1GiB",
	})); err != nil {
		t.Errorf("s3 with a cache: %v", err)
	}
}

func TestBlobChecksums(t *testing.T) {
	cfg, err := Load("", base(nil))
	if err != nil {
		t.Fatal(err)
	}
	if want := (BlobChecksums{Enabled: true, BytesPerSecond: 32 << 20, Interval: 6 * time.Hour, Budget: 10 * time.Minute}); cfg.Blob.Checksums != want {
		t.Errorf("defaults = %+v, want %+v", cfg.Blob.Checksums, want)
	}
	cfg, err = Load(writeFile(t, "blob:\n  checksums:\n    enabled: false\n    bytesPerSecond: 8MiB\n    interval: 1h\n    budget: 5m\n"), base(nil))
	if err != nil {
		t.Fatal(err)
	}
	if want := (BlobChecksums{BytesPerSecond: 8 << 20, Interval: time.Hour, Budget: 5 * time.Minute}); cfg.Blob.Checksums != want {
		t.Errorf("from file = %+v, want %+v", cfg.Blob.Checksums, want)
	}
	cfg, err = Load("", base(map[string]string{
		"STASHYARD_BLOB_CHECKSUMS_ENABLED": "false", "STASHYARD_BLOB_CHECKSUMS_BYTES_PER_SECOND": "100MB",
		"STASHYARD_BLOB_CHECKSUMS_INTERVAL": "12h", "STASHYARD_BLOB_CHECKSUMS_BUDGET": "30m",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if want := (BlobChecksums{BytesPerSecond: 100e6, Interval: 12 * time.Hour, Budget: 30 * time.Minute}); cfg.Blob.Checksums != want {
		t.Errorf("from env = %+v, want %+v", cfg.Blob.Checksums, want)
	}
}

func TestWebhookNetworks(t *testing.T) {
	w := Webhooks{AllowedNetworks: []string{"10.20.0.0/16", "::ffff:192.168.1.0/120"},
		RepositoryAllowedNetworks: []string{" 172.16.0.0/12 "}}
	got, err := w.Networks()
	if err != nil || len(got) != 2 || got[0].String() != "10.20.0.0/16" || got[1].String() != "192.168.1.0/24" {
		t.Fatalf("Networks = %v, %v (IPv4-mapped networks must become IPv4)", got, err)
	}
	repo, err := w.RepositoryNetworks()
	if err != nil || len(repo) != 1 || repo[0].String() != "172.16.0.0/12" {
		t.Fatalf("RepositoryNetworks = %v, %v", repo, err)
	}
	for _, bad := range []string{"10.0.0.1", "::ffff:0:0/80", "nonsense"} {
		if _, err := (Webhooks{RepositoryAllowedNetworks: []string{bad}}).RepositoryNetworks(); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestReplicationPuller(t *testing.T) {
	cfg, err := Load("", base(map[string]string{"STASHYARD_REPLICATION_AUTO_RESYNC": "false",
		"STASHYARD_REPLICATION_PULL_INTERVAL": "500ms", "STASHYARD_REPLICATION_RECONCILE_INTERVAL": "0s",
		"STASHYARD_REPLICATION_PREFETCH": "8", "STASHYARD_REPLICATION_STALL_AFTER": "3",
		"STASHYARD_REPLICATION_PEER_TIMEOUT": "5s"}))
	if err != nil {
		t.Fatal(err)
	}
	r := cfg.Replication
	if r.AutoResync || r.PullInterval != 500*time.Millisecond || r.ReconcileInterval != 0 || r.Prefetch != 8 ||
		r.StallAfter != 3 || r.MaxBackoff != 5*time.Minute || r.TrashRetention != 30*24*time.Hour ||
		r.PeerTimeout != 5*time.Second {
		t.Errorf("replication = %+v", r)
	}
	if Default().Replication.PeerTimeout != 30*time.Second {
		t.Errorf("replication.peerTimeout defaults to %s", Default().Replication.PeerTimeout)
	}
	if !Default().Replication.AutoResync {
		t.Error("replication.autoResync is off by default")
	}
	for name, file := range map[string]string{
		"fast pull":         "replication:\n  pullInterval: 1ms\n",
		"backoff too short": "replication:\n  pullInterval: 10s\n  maxBackoff: 1s\n",
		"reconcile":         "replication:\n  reconcileInterval: 1s\n",
		"prefetch":          "replication:\n  prefetch: 0\n",
		"stall":             "replication:\n  stallAfter: 0\n",
		"trash":             "replication:\n  trashRetention: 1m\n",
		"peer timeout":      "replication:\n  peerTimeout: 100ms\n",
		"cert without key":  "replication:\n  clientCertFile: /etc/stashyard/client.pem\n",
	} {
		if _, err := Load(writeFile(t, file), base(nil)); err == nil || !strings.Contains(err.Error(), "replication.") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestArtifactory(t *testing.T) {
	cfg, err := Load("", base(nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Artifactory.Enabled || cfg.Artifactory.Version != "7.90.0" || len(cfg.Artifactory.Aliases) != 0 ||
		cfg.Artifactory.FolderDelete.MaxFiles != 10000 || cfg.Artifactory.Listing.MaxEntries != 100000 {
		t.Errorf("defaults = %+v, want off, 7.90.0, no aliases, folder deletes of 10000 files, listings of 100000 entries",
			cfg.Artifactory)
	}
	cfg, err = Load(writeFile(t, "artifactory:\n  listing:\n    maxEntries: 60\n"), base(nil))
	if err != nil || cfg.Artifactory.Listing.MaxEntries != 60 {
		t.Errorf("listing.maxEntries from file = %+v, %v", cfg.Artifactory.Listing, err)
	}
	cfg, err = Load("", base(map[string]string{"STASHYARD_ARTIFACTORY_LISTING_MAX_ENTRIES": "8"}))
	if err != nil || cfg.Artifactory.Listing.MaxEntries != 8 {
		t.Errorf("listing.maxEntries from env = %+v, %v", cfg.Artifactory.Listing, err)
	}
	if a := cfg.Artifactory.AQL; a.MaxQueryLength != 6000 || a.MaxResults != 10000 || a.Timeout != 10*time.Second {
		t.Errorf("aql defaults = %+v", a)
	}
	cfg, err = Load(writeFile(t, "artifactory:\n  aql:\n    maxQueryLength: 9000\n    maxResults: 500\n    timeout: 3s\n"), base(nil))
	if a := cfg.Artifactory.AQL; err != nil || a.MaxQueryLength != 9000 || a.MaxResults != 500 || a.Timeout != 3*time.Second {
		t.Errorf("aql from file = %+v, %v", a, err)
	}
	cfg, err = Load("", base(map[string]string{"STASHYARD_ARTIFACTORY_AQL_MAX_QUERY_LENGTH": "7000",
		"STASHYARD_ARTIFACTORY_AQL_MAX_RESULTS": "20", "STASHYARD_ARTIFACTORY_AQL_TIMEOUT": "2s"}))
	if a := cfg.Artifactory.AQL; err != nil || a.MaxQueryLength != 7000 || a.MaxResults != 20 || a.Timeout != 2*time.Second {
		t.Errorf("aql from env = %+v, %v", a, err)
	}
	for _, bad := range []string{"maxQueryLength: 10", "maxResults: 0", "maxResults: 100001", "timeout: 1ms"} {
		if _, err := Load(writeFile(t, "artifactory:\n  aql:\n    "+bad+"\n"), base(nil)); err == nil ||
			!strings.Contains(err.Error(), "artifactory.aql.") {
			t.Errorf("aql %s: %v", bad, err)
		}
	}
	if l := cfg.Artifactory.Listing; l.MaxEntries != 100000 || l.Timeout != 30*time.Second {
		t.Errorf("listing defaults = %+v", l)
	}
	if c, err := Load("", base(map[string]string{"STASHYARD_ARTIFACTORY_LISTING_TIMEOUT": "45s"})); err != nil ||
		c.Artifactory.Listing.Timeout != 45*time.Second {
		t.Errorf("listing timeout from env: %v", err)
	}
	for _, bad := range []string{"timeout: 1ms", "timeout: 11m"} {
		if _, err := Load(writeFile(t, "artifactory:\n  listing:\n    "+bad+"\n"), base(nil)); err == nil ||
			!strings.Contains(err.Error(), "artifactory.listing.timeout must be between 100ms and 10m") {
			t.Errorf("listing %s: %v", bad, err)
		}
	}
	if r := cfg.Artifactory; r.Rate != (ArtifactoryRate{}) ||
		r.Search.Rate != (ArtifactoryRate{PerSecond: 50, Burst: 100}) {
		t.Errorf("default rates = %+v, %+v", r.Rate, r.Search.Rate)
	}
	cfg, err = Load(writeFile(t, "artifactory:\n  rate:\n    perSecond: 50\n  search:\n    rate:\n      burst: 5\n"),
		base(map[string]string{"STASHYARD_ARTIFACTORY_RATE_BURST": "60", "STASHYARD_ARTIFACTORY_SEARCH_RATE_PER_SECOND": "3"}))
	if r := cfg.Artifactory; err != nil || r.Rate != (ArtifactoryRate{PerSecond: 50, Burst: 60}) ||
		r.Search.Rate != (ArtifactoryRate{PerSecond: 3, Burst: 5}) {
		t.Errorf("rates from file and env = %+v, %+v, %v", r.Rate, r.Search.Rate, err)
	}
	for _, bad := range []string{"rate:\n    perSecond: 5", "rate:\n    perSecond: 5\n    burst: 1000001",
		"search:\n    rate:\n      perSecond: 0"} {
		if _, err := Load(writeFile(t, "artifactory:\n  "+bad+"\n"), base(nil)); err == nil ||
			!strings.Contains(err.Error(), "must be between 1 and 1000000") {
			t.Errorf("rate %q: %v", bad, err)
		}
	}
	cfg, err = Load(writeFile(t, "artifactory:\n  folderDelete:\n    maxFiles: 50\n"), base(nil))
	if err != nil || cfg.Artifactory.FolderDelete.MaxFiles != 50 {
		t.Errorf("folderDelete.maxFiles from file = %+v, %v", cfg.Artifactory.FolderDelete, err)
	}
	cfg, err = Load("", base(map[string]string{"STASHYARD_ARTIFACTORY_FOLDER_DELETE_MAX_FILES": "7"}))
	if err != nil || cfg.Artifactory.FolderDelete.MaxFiles != 7 {
		t.Errorf("folderDelete.maxFiles from env = %+v, %v", cfg.Artifactory.FolderDelete, err)
	}
	cfg, err = Load(writeFile(t, "server:\n  publicURL: https://registry.example.org\nartifactory:\n  enabled: true\n"+
		"  version: 7.100.1\n  aliases:\n    Libs-Release-Local: maven-releases\n    npm.remote_1: npmjs\n"), base(nil))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"Libs-Release-Local": "maven-releases", "npm.remote_1": "npmjs"}; !cfg.Artifactory.Enabled ||
		cfg.Artifactory.Version != "7.100.1" || !reflect.DeepEqual(cfg.Artifactory.Aliases, want) {
		t.Errorf("from file = %+v", cfg.Artifactory)
	}
	cfg, err = Load("", base(map[string]string{
		"STASHYARD_PUBLIC_URL": "https://registry.example.org", "STASHYARD_ARTIFACTORY_ENABLED": "true",
		"STASHYARD_ARTIFACTORY_VERSION": "7.84.3",
		"STASHYARD_ARTIFACTORY_ALIASES": " libs-release = maven-releases ,, Generic-Local=files,",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"libs-release": "maven-releases", "Generic-Local": "files"}; !cfg.Artifactory.Enabled ||
		cfg.Artifactory.Version != "7.84.3" || !reflect.DeepEqual(cfg.Artifactory.Aliases, want) {
		t.Errorf("from env = %+v", cfg.Artifactory)
	}
	// An empty variable clears the file's aliases.
	cfg, err = Load(writeFile(t, "artifactory:\n  aliases:\n    a: b\n"), base(map[string]string{"STASHYARD_ARTIFACTORY_ALIASES": ""}))
	if err != nil || len(cfg.Artifactory.Aliases) != 0 {
		t.Errorf("empty env = %+v, %v; want no aliases", cfg.Artifactory.Aliases, err)
	}
	// A missing alias target is not a configuration error: only the repositories, at startup, can tell, and then it
	// is a warning (internal/artifactory.CheckRepositories).
	if _, err := Load(writeFile(t, "artifactory:\n  aliases:\n    Old-Local: deleted-since\n"), base(nil)); err != nil {
		t.Errorf("an alias to a repository that may not exist: %v", err)
	}
}

func TestArtifactoryErrors(t *testing.T) {
	for _, c := range []struct {
		name, file string
		env        map[string]string
		want       string
	}{
		{"enabled without publicURL", "artifactory:\n  enabled: true\n", nil, "artifactory.enabled needs server.publicURL"},
		{"enabled by env without publicURL", "", map[string]string{"STASHYARD_ARTIFACTORY_ENABLED": "true"}, "server.publicURL"},
		{"invalid version", "artifactory:\n  version: latest\n", nil, `artifactory.version "latest"`},
		{"version with a suffix", "", map[string]string{"STASHYARD_ARTIFACTORY_VERSION": "7.90.0-rc1"}, "artifactory.version"},
		{"key with a slash", "artifactory:\n  aliases:\n    a/b: libs\n", nil, `key "a/b" must be 1-64 characters`},
		{"key starting with a dot", "artifactory:\n  aliases:\n    .hidden: libs\n", nil, `key ".hidden"`},
		{"key too long", "artifactory:\n  aliases:\n    " + strings.Repeat("k", 65) + ": libs\n", nil, "must be 1-64 characters"},
		{"reserved key", "artifactory:\n  aliases:\n    api: libs\n", nil, `key "api" is reserved`},
		{"reserved key, any case", "artifactory:\n  aliases:\n    API: libs\n", nil, `key "API" is reserved`},
		{"target not a name", "artifactory:\n  aliases:\n    Libs: Libs-Local\n", nil, `Libs maps to "Libs-Local", which is not a valid repository name`},
		{"empty target", "", map[string]string{"STASHYARD_ARTIFACTORY_ALIASES": "libs="}, "not a valid repository name"},
		{"alias to itself", "artifactory:\n  aliases:\n    libs: libs\n", nil, "libs maps to itself"},
		{"malformed env pair", "", map[string]string{"STASHYARD_ARTIFACTORY_ALIASES": "libs=files,broken"}, `ARTIFACTORY_ALIASES: "broken" is not key=name`},
		{"bad env bool", "", map[string]string{"STASHYARD_ARTIFACTORY_ENABLED": "maybe"}, "ARTIFACTORY_ENABLED"},
		{"no folder delete", "artifactory:\n  folderDelete:\n    maxFiles: 0\n", nil, "artifactory.folderDelete.maxFiles must be between 1 and 1000000, not 0"},
		{"folder delete too large", "", map[string]string{"STASHYARD_ARTIFACTORY_FOLDER_DELETE_MAX_FILES": "1000001"}, "folderDelete.maxFiles"},
		{"no listing", "artifactory:\n  listing:\n    maxEntries: 0\n", nil, "artifactory.listing.maxEntries must be between 1 and 1000000, not 0"},
		{"listing too large", "", map[string]string{"STASHYARD_ARTIFACTORY_LISTING_MAX_ENTRIES": "1000001"}, "listing.maxEntries"},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := ""
			if c.file != "" {
				path = writeFile(t, c.file)
			}
			_, err := Load(path, base(c.env))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want %q", err, c.want)
			}
		})
	}
}

func TestDefaultTokenLifetimes(t *testing.T) {
	const day = 24 * time.Hour
	if p := Default().Auth.Tokens; p.DefaultLifetime != 90*day || p.MaxLifetime != 365*day {
		t.Errorf("default token policy = %+v, want a 90-day default and a 365-day maximum", p)
	}
}

func TestMCP(t *testing.T) {
	c, err := Load("", base(nil))
	if err != nil {
		t.Fatal(err)
	}
	if m := c.MCP; m.Enabled || m.Rate != (MCPRate{PerSecond: 20, Burst: 40}) || m.APIKeys != MCPKeysAll {
		t.Errorf("default mcp = %+v, want off, 20/s with bursts of 40, every principal's keys", m)
	}
	c, err = Load(writeFile(t, "mcp:\n  enabled: true\n  rate:\n    perSecond: 5\n    burst: 10\n"), base(map[string]string{
		"STASHYARD_MCP_API_KEYS": "service", "STASHYARD_MCP_RATE_BURST": "15"}))
	if err != nil {
		t.Fatal(err)
	}
	if m := c.MCP; !m.Enabled || m.Rate != (MCPRate{PerSecond: 5, Burst: 15}) || m.APIKeys != MCPKeysService {
		t.Errorf("mcp = %+v", m)
	}
	for _, c := range []struct {
		name, file string
		env        map[string]string
		want       string
	}{
		{"no rate", "mcp:\n  rate:\n    perSecond: 0\n", nil, "mcp.rate.perSecond must be between 1 and 1000000, not 0"},
		{"no burst", "", map[string]string{"STASHYARD_MCP_RATE_BURST": "0"}, "mcp.rate.burst"},
		{"unknown key policy", "mcp:\n  apiKeys: people\n", nil, `mcp.apiKeys must be "all" or "service", not "people"`},
		{"bad env bool", "", map[string]string{"STASHYARD_MCP_ENABLED": "maybe"}, "MCP_ENABLED"},
	} {
		t.Run(c.name, func(t *testing.T) {
			path := ""
			if c.file != "" {
				path = writeFile(t, c.file)
			}
			_, err := Load(path, base(c.env))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %v, want %q", err, c.want)
			}
		})
	}
}
