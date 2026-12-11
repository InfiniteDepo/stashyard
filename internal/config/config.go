// SPDX-License-Identifier: Apache-2.0

// Package config loads node configuration from defaults, an optional YAML file and environment variables, in that
// order of precedence (environment wins). Every string setting that has an environment variable also accepts
// <VAR>_FILE, naming a file to read the value from (for Kubernetes secrets and similar).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/storage/azure"
	"github.com/infinitedepo/stashyard/internal/storage/s3"
)

// EnvPrefix is the prefix of every environment variable Stashyard reads.
const EnvPrefix = "STASHYARD_"

// Config is the configuration of one Stashyard node.
type Config struct {
	Node     Node      `yaml:"node"`
	Server   Server    `yaml:"server"`
	Log      Log       `yaml:"log"`
	Database db.Config `yaml:"database"`
	Storage  Storage   `yaml:"storage"`
	Auth     Auth      `yaml:"auth"`
	Secrets  Secrets   `yaml:"secrets"`
	GC       GC        `yaml:"gc"`
	Jobs     Jobs      `yaml:"jobs"`
	Remote   Remote    `yaml:"remote"`
}

// Node identifies this process in the cluster.
type Node struct {
	// ID appears in job claims and logs. Defaults to hostname-pid.
	ID string `yaml:"id"`
}

// Server configures the HTTP listener.
type Server struct {
	// Listen is the address to listen on, e.g. ":8080" or "192.0.2.10:8080".
	Listen string `yaml:"listen"`
	// ShutdownTimeout bounds how long in-flight requests may take to finish after a shutdown signal.
	ShutdownTimeout time.Duration `yaml:"shutdownTimeout"`
	// ReadHeaderTimeout bounds how long a client may take to send request headers.
	ReadHeaderTimeout time.Duration `yaml:"readHeaderTimeout"`
}

// Log configures structured logging.
type Log struct {
	// Level is one of debug, info, warn, error.
	Level string `yaml:"level"`
	// Format is json (default) or text.
	Format string `yaml:"format"`
}

// Storage selects and configures the blob store.
type Storage struct {
	// Type is filesystem, s3 or azure.
	Type       string       `yaml:"type"`
	Filesystem Filesystem   `yaml:"filesystem"`
	S3         s3.Config    `yaml:"s3"`
	Azure      azure.Config `yaml:"azure"`
}

// Filesystem configures the filesystem driver.
type Filesystem struct {
	Path string `yaml:"path"`
}

// Auth configures authentication.
type Auth struct {
	// BootstrapToken grants admin access (writes, repository management) until users and permissions exist.
	// Without it the node is read-only.
	BootstrapToken string `yaml:"bootstrapToken"`
}

// Secrets configures encryption of secrets stored in the database.
type Secrets struct {
	// Key is a base64-encoded 32-byte master key. Without it, upstream credentials cannot be stored.
	Key string `yaml:"key"`
}

// GC configures blob garbage collection.
type GC struct {
	Interval    time.Duration `yaml:"interval"`
	Grace       time.Duration `yaml:"grace"`
	UploadGrace time.Duration `yaml:"uploadGrace"`
}

// Jobs configures the background job workers on this node.
type Jobs struct {
	Workers int `yaml:"workers"`
}

// Remote configures upstream downloads.
type Remote struct {
	Timeout      time.Duration `yaml:"timeout"`
	StallTimeout time.Duration `yaml:"stallTimeout"`
	Attempts     int           `yaml:"attempts"`
}

// Default returns the built-in defaults.
func Default() Config {
	return Config{
		Server: Server{
			Listen:            ":8080",
			ShutdownTimeout:   30 * time.Second,
			ReadHeaderTimeout: 10 * time.Second,
		},
		Log:      Log{Level: "info", Format: "json"},
		Database: db.Config{AutoMigrate: true, MaxConns: 32},
		Storage:  Storage{Type: "filesystem", Filesystem: Filesystem{Path: "./data"}},
		GC:       GC{Interval: time.Hour, Grace: 24 * time.Hour, UploadGrace: 24 * time.Hour},
		Jobs:     Jobs{Workers: 4},
		Remote:   Remote{Timeout: 30 * time.Second, StallTimeout: 30 * time.Second, Attempts: 4},
	}
}

// LookupEnv matches os.LookupEnv; tests pass their own.
type LookupEnv func(key string) (string, bool)

// Load builds the configuration. path may be empty, in which case no file is read. lookup may be nil, in which case
// os.LookupEnv is used.
func Load(path string, lookup LookupEnv) (Config, error) {
	if lookup == nil {
		lookup = os.LookupEnv
	}
	cfg := Default()

	if path != "" {
		data, err := os.ReadFile(path) //nolint:gosec // G304: the operator chooses the config path.
		if err != nil {
			return Config{}, fmt.Errorf("read config file: %w", err)
		}
		if err := decodeYAML(data, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse config file %s: %w", path, err)
		}
	}

	if err := applyEnv(&cfg, lookup); err != nil {
		return Config{}, err
	}
	if cfg.Node.ID == "" {
		host, _ := os.Hostname()
		cfg.Node.ID = fmt.Sprintf("%s-%d", host, os.Getpid())
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// decodeYAML decodes strictly: unknown keys are errors so typos do not pass silently.
func decodeYAML(data []byte, cfg *Config) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

func applyEnv(cfg *Config, lookup LookupEnv) error {
	strs := map[string]*string{
		"NODE_ID":                 &cfg.Node.ID,
		"LISTEN":                  &cfg.Server.Listen,
		"LOG_LEVEL":               &cfg.Log.Level,
		"LOG_FORMAT":              &cfg.Log.Format,
		"DATABASE_URL":            &cfg.Database.URL,
		"STORAGE_TYPE":            &cfg.Storage.Type,
		"STORAGE_PATH":            &cfg.Storage.Filesystem.Path,
		"S3_BUCKET":               &cfg.Storage.S3.Bucket,
		"S3_PREFIX":               &cfg.Storage.S3.Prefix,
		"S3_REGION":               &cfg.Storage.S3.Region,
		"S3_ENDPOINT":             &cfg.Storage.S3.Endpoint,
		"S3_ACCESS_KEY_ID":        &cfg.Storage.S3.AccessKeyID,
		"S3_SECRET_ACCESS_KEY":    &cfg.Storage.S3.SecretAccessKey,
		"AZURE_CONNECTION_STRING": &cfg.Storage.Azure.ConnectionString,
		"AZURE_ACCOUNT_URL":       &cfg.Storage.Azure.AccountURL,
		"AZURE_CONTAINER":         &cfg.Storage.Azure.Container,
		"AZURE_PREFIX":            &cfg.Storage.Azure.Prefix,
		"BOOTSTRAP_TOKEN":         &cfg.Auth.BootstrapToken,
		"SECRETS_KEY":             &cfg.Secrets.Key,
	}
	for key, dst := range strs {
		v, ok, err := lookupWithFile(lookup, EnvPrefix+key)
		if err != nil {
			return err
		}
		if ok {
			*dst = v
		}
	}

	bools := map[string]*bool{
		"DATABASE_AUTO_MIGRATE":  &cfg.Database.AutoMigrate,
		"S3_USE_PATH_STYLE":      &cfg.Storage.S3.UsePathStyle,
		"AZURE_CREATE_CONTAINER": &cfg.Storage.Azure.CreateContainer,
	}
	for key, dst := range bools {
		if v, ok := lookup(EnvPrefix + key); ok {
			switch strings.ToLower(v) {
			case "1", "true", "yes", "on":
				*dst = true
			case "0", "false", "no", "off", "":
				*dst = false
			default:
				return fmt.Errorf("%s%s: %q is not a boolean", EnvPrefix, key, v)
			}
		}
	}

	ints := map[string]*int{
		"JOBS_WORKERS":    &cfg.Jobs.Workers,
		"REMOTE_ATTEMPTS": &cfg.Remote.Attempts,
	}
	for key, dst := range ints {
		if v, ok := lookup(EnvPrefix + key); ok {
			if _, err := fmt.Sscanf(v, "%d", dst); err != nil {
				return fmt.Errorf("%s%s: %q is not an integer", EnvPrefix, key, v)
			}
		}
	}
	if v, ok := lookup(EnvPrefix + "DATABASE_MAX_CONNS"); ok {
		if _, err := fmt.Sscanf(v, "%d", &cfg.Database.MaxConns); err != nil {
			return fmt.Errorf("%sDATABASE_MAX_CONNS: %q is not an integer", EnvPrefix, v)
		}
	}

	durations := map[string]*time.Duration{
		"SHUTDOWN_TIMEOUT":     &cfg.Server.ShutdownTimeout,
		"READ_HEADER_TIMEOUT":  &cfg.Server.ReadHeaderTimeout,
		"GC_INTERVAL":          &cfg.GC.Interval,
		"GC_GRACE":             &cfg.GC.Grace,
		"GC_UPLOAD_GRACE":      &cfg.GC.UploadGrace,
		"REMOTE_TIMEOUT":       &cfg.Remote.Timeout,
		"REMOTE_STALL_TIMEOUT": &cfg.Remote.StallTimeout,
	}
	for key, dst := range durations {
		if v, ok := lookup(EnvPrefix + key); ok {
			d, err := time.ParseDuration(v)
			if err != nil {
				return fmt.Errorf("%s%s: %w", EnvPrefix, key, err)
			}
			*dst = d
		}
	}
	return nil
}

// lookupWithFile reads KEY, or the file named by KEY_FILE. Setting both is an error.
func lookupWithFile(lookup LookupEnv, key string) (string, bool, error) {
	v, ok := lookup(key)
	file, fileOK := lookup(key + "_FILE")
	switch {
	case ok && fileOK:
		return "", false, fmt.Errorf("set %s or %s_FILE, not both", key, key)
	case fileOK:
		b, err := os.ReadFile(file) //nolint:gosec // G304: the operator chooses the secret file.
		if err != nil {
			return "", false, fmt.Errorf("%s_FILE: %w", key, err)
		}
		return strings.TrimRight(string(b), "\r\n"), true, nil
	}
	return v, ok, nil
}

// Validate reports every invalid setting at once.
func (c Config) Validate() error {
	var errs []error
	if _, _, err := net.SplitHostPort(c.Server.Listen); err != nil {
		errs = append(errs, fmt.Errorf("server.listen %q: %w", c.Server.Listen, err))
	}
	if c.Server.ShutdownTimeout <= 0 {
		errs = append(errs, errors.New("server.shutdownTimeout must be positive"))
	}
	if c.Server.ReadHeaderTimeout <= 0 {
		errs = append(errs, errors.New("server.readHeaderTimeout must be positive"))
	}
	switch c.Log.Level {
	case "debug", "info", "warn", "error":
	default:
		errs = append(errs, fmt.Errorf("log.level %q: must be debug, info, warn or error", c.Log.Level))
	}
	switch c.Log.Format {
	case "json", "text":
	default:
		errs = append(errs, fmt.Errorf("log.format %q: must be json or text", c.Log.Format))
	}
	if c.Database.URL == "" {
		errs = append(errs, errors.New("database.url (STASHYARD_DATABASE_URL) is required"))
	}
	switch c.Storage.Type {
	case "filesystem":
		if c.Storage.Filesystem.Path == "" {
			errs = append(errs, errors.New("storage.filesystem.path is required"))
		}
	case "s3":
		if c.Storage.S3.Bucket == "" {
			errs = append(errs, errors.New("storage.s3.bucket is required"))
		}
	case "azure":
		if c.Storage.Azure.Container == "" {
			errs = append(errs, errors.New("storage.azure.container is required"))
		}
		if c.Storage.Azure.ConnectionString == "" && c.Storage.Azure.AccountURL == "" {
			errs = append(errs, errors.New("storage.azure needs connectionString or accountURL"))
		}
	default:
		errs = append(errs, fmt.Errorf("storage.type %q: must be filesystem, s3 or azure", c.Storage.Type))
	}
	if c.GC.Interval <= 0 || c.GC.Grace < time.Hour || c.GC.UploadGrace < time.Hour {
		errs = append(errs, errors.New("gc.interval must be positive, and gc.grace and gc.uploadGrace at least 1h"))
	}
	if c.Jobs.Workers < 1 {
		errs = append(errs, errors.New("jobs.workers must be at least 1"))
	}
	if c.Remote.Timeout <= 0 || c.Remote.StallTimeout <= 0 || c.Remote.Attempts < 1 {
		errs = append(errs, errors.New("remote.timeout and remote.stallTimeout must be positive and remote.attempts at least 1"))
	}
	return errors.Join(errs...)
}
