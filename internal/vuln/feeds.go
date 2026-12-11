// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
)

// DefaultOSVURL is the public OSV export bucket: <url>/<ecosystem>/all.zip.
const DefaultOSVURL = "https://osv-vulnerabilities.storage.googleapis.com"

// DefaultFeeds are the OSV ecosystems of the package formats Stashyard serves.
var DefaultFeeds = []string{
	"npm", "PyPI", "Maven", "Go", "crates.io", "NuGet", "RubyGems", "Packagist", "Pub", "SwiftURL", "CRAN",
	"ConanCenter", "Hex", "Debian", "Ubuntu", "Alpine", "AlmaLinux", "Rocky Linux",
}

// RefreshJobKind is the scheduled job that refreshes advisory feeds.
const RefreshJobKind = "vuln.refresh"

var feedNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

// ValidFeed reports whether name can be a feed name (an OSV ecosystem).
func ValidFeed(name string) bool { return feedNameRE.MatchString(name) }

// FeedOptions configures Refresh.
type FeedOptions struct {
	// URL is an OSV export base: https://... (or http:// for a mirror) or file:///dir for an air-gapped
	// directory holding <ecosystem>/all.zip. Empty disables refreshing.
	URL   string
	Feeds []string
	// MaxSize caps one export download; default 4 GiB.
	MaxSize    int64
	HTTPClient *http.Client
}

// Refresh brings every feed up to date, importing exports that changed since the last refresh. It runs under a
// cluster-wide lock, and keeps going when one feed fails. changed reports whether any advisories changed.
func (s *Store) Refresh(ctx context.Context, opts FeedOptions) (changed bool, err error) {
	if opts.URL == "" {
		return false, nil
	}
	base, err := url.Parse(strings.TrimSuffix(opts.URL, "/"))
	if err != nil || (base.Scheme != "https" && base.Scheme != "http" && base.Scheme != "file") {
		return false, fmt.Errorf("vulnerability feed url %q must be https://, http:// or file://", opts.URL)
	}
	if opts.MaxSize <= 0 {
		opts.MaxSize = 4 << 30
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 30 * time.Minute}
	}
	var errs []error
	lockErr := db.WithLock(ctx, s.pool, db.LockKey("vuln-feeds"), func(*pgxpool.Conn) error {
		for _, feed := range opts.Feeds {
			c, err := s.refreshFeed(ctx, base, feed, opts)
			changed = changed || c
			if err != nil {
				errs = append(errs, fmt.Errorf("feed %s: %w", feed, err))
				if rerr := s.feedChecked(ctx, feed, err); rerr != nil {
					return rerr
				}
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
		}
		return nil
	})
	if lockErr != nil {
		errs = append(errs, lockErr)
	}
	return changed, errors.Join(errs...)
}

func (s *Store) refreshFeed(ctx context.Context, base *url.URL, feed string, opts FeedOptions) (bool, error) {
	if !ValidFeed(feed) {
		return false, fmt.Errorf("invalid feed name %q", feed)
	}
	prev, err := s.feedETag(ctx, feed)
	if err != nil {
		return false, err
	}
	if base.Scheme == "file" {
		path := filepath.Join(base.Path, feed, "all.zip")
		st, err := os.Stat(path) //nolint:gosec // G703: the administrator configures the directory; feed names are validated.
		if err != nil {
			return false, err
		}
		etag := fmt.Sprintf("file:%d:%d", st.Size(), st.ModTime().UnixNano())
		if etag == prev {
			return false, s.feedChecked(ctx, feed, nil)
		}
		f, err := os.Open(path) //nolint:gosec // G304: the administrator configures the directory.
		if err != nil {
			return false, err
		}
		defer func() { _ = f.Close() }()
		_, err = s.ImportZip(ctx, feed, f, st.Size(), etag)
		return err == nil, err
	}
	u := base.String() + "/" + url.PathEscape(feed) + "/all.zip"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, err
	}
	if prev != "" && !strings.HasPrefix(prev, "sha256:") {
		req.Header.Set("If-None-Match", prev)
	}
	res, err := opts.HTTPClient.Do(req) //nolint:gosec // G704: the administrator configures the feed URL.
	if err != nil {
		return false, err
	}
	defer func() { _ = res.Body.Close() }()
	switch res.StatusCode {
	case http.StatusNotModified:
		return false, s.feedChecked(ctx, feed, nil)
	case http.StatusOK:
	default:
		return false, fmt.Errorf("GET %s: HTTP %d", u, res.StatusCode)
	}
	// Without an ETag, the content hash tells whether the export changed.
	return s.importStream(ctx, feed, res.Body, opts.MaxSize, res.Header.Get("ETag"), prev)
}

// ImportUpload imports an OSV export uploaded by an administrator (air-gapped installs).
func (s *Store) ImportUpload(ctx context.Context, feed string, r io.Reader, maxSize int64) (int, error) {
	if !ValidFeed(feed) {
		return 0, invalid("feed %q must be an OSV ecosystem name such as npm or Debian", feed)
	}
	var n int
	err := db.WithLock(ctx, s.pool, db.LockKey("vuln-feeds"), func(*pgxpool.Conn) error {
		var err error
		f, size, sum, err := spool(r, maxSize)
		if err != nil {
			return err
		}
		defer cleanup(f)
		n, err = s.ImportZip(ctx, feed, f, size, "upload:"+sum)
		return err
	})
	return n, err
}

// importStream spools r to a temporary file (zip needs random access) and imports it, unless its validator (the
// ETag, or else the content hash) equals prev.
func (s *Store) importStream(ctx context.Context, feed string, r io.Reader, maxSize int64, etag, prev string) (bool, error) {
	f, size, sum, err := spool(r, maxSize)
	if err != nil {
		return false, err
	}
	defer cleanup(f)
	if etag == "" {
		etag = "sha256:" + sum
	}
	if etag == prev {
		return false, s.feedChecked(ctx, feed, nil)
	}
	_, err = s.ImportZip(ctx, feed, f, size, etag)
	return err == nil, err
}

func spool(r io.Reader, maxSize int64) (*os.File, int64, string, error) {
	f, err := os.CreateTemp("", "stashyard-osv-*.zip")
	if err != nil {
		return nil, 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, maxSize+1))
	if err == nil && n > maxSize {
		err = fmt.Errorf("%w: export larger than %d bytes", ErrInvalidFeed, maxSize)
	}
	if err != nil {
		cleanup(f)
		return nil, 0, "", err
	}
	return f, n, hex.EncodeToString(h.Sum(nil)), nil
}

func cleanup(f *os.File) {
	_ = f.Close()
	_ = os.Remove(f.Name())
}
