// SPDX-License-Identifier: Apache-2.0

// Package artifactoryimport reads the configuration of a JFrog Artifactory instance through its REST API (repositories,
// users, groups and permission targets) and creates the matching Stashyard objects through Stashyard's REST API. It
// copies no artifacts. Every run plans first: what to create, what to update, what is unchanged and what cannot be
// mapped; a dry run stops there.
package artifactoryimport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode"
)

// Bounds on what is read from Artifactory, so a wrong URL or a misbehaving server cannot exhaust memory or loop.
const (
	// MaxListBytes bounds one response of a list endpoint (one page of it, when paged).
	MaxListBytes = 64 << 20
	// MaxObjectBytes bounds the response for one repository, user, group or permission target.
	MaxObjectBytes = 4 << 20
	// MaxItems bounds the entries of one list, over all its pages.
	MaxItems = 100_000
	// MaxPages bounds the pages of one paged list.
	MaxPages = 1_000
	// MaxTotalBytes bounds everything read from Artifactory in one run, all lists and objects together.
	MaxTotalBytes = 512 << 20
	// MaxTokenBytes bounds the token file.
	MaxTokenBytes = 64 << 10
)

// Errors a Source returns, wrapped with the request that failed.
var (
	ErrUnauthorized = errors.New("artifactory refused the token")
	ErrNotFound     = errors.New("not found in artifactory")
	ErrMalformed    = errors.New("malformed response from artifactory")
	ErrTooLarge     = errors.New("artifactory response too large")
)

// Source reads an Artifactory instance's REST API with one token.
type Source struct {
	base  *url.URL
	token string
	http  *http.Client
	// read is how much the run has read so far; maxTotal bounds it (MaxTotalBytes).
	read, maxTotal int64
}

// ReadToken reads an Artifactory access token (or API key) from a file: the file's content with surrounding white
// space removed. The token is never part of an error message.
func ReadToken(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the admin names the token file.
	if err != nil {
		return "", fmt.Errorf("open the token file: %w", err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, MaxTokenBytes+1))
	if err != nil {
		return "", fmt.Errorf("read the token file: %w", err)
	}
	if len(b) > MaxTokenBytes {
		return "", fmt.Errorf("the token file is larger than %d bytes", MaxTokenBytes)
	}
	tok := strings.TrimSpace(string(b))
	if tok == "" {
		return "", errors.New("the token file is empty")
	}
	if strings.IndexFunc(tok, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", errors.New("the token file must hold one token, without spaces or line breaks inside it")
	}
	return tok, nil
}

// NewSource returns a Source for the Artifactory at base, such as https://artifactory.example.com/artifactory. hc may
// be nil for a client with a 60 second timeout; NewSource replaces its CheckRedirect either way, so that the token
// never goes to another server.
func NewSource(base, token string, hc *http.Client) (*Source, error) {
	u, err := url.Parse(strings.TrimSuffix(base, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("the Artifactory URL must be an absolute http or https URL, e.g. https://artifactory.example.com/artifactory")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the Artifactory URL must not hold credentials, a query or a fragment: the token comes from the token file")
	}
	if token == "" {
		return nil, errors.New("no Artifactory token")
	}
	c := &http.Client{Timeout: 60 * time.Second}
	if hc != nil {
		cp := *hc
		c = &cp
	}
	// The token is in a header of every request, and a client follows a redirect with the same headers (Go drops
	// Authorization on a move to another host, but not X-JFrog-Art-Api). A redirect is followed only within the
	// same scheme, host and port.
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !sameOrigin(u, req.URL) {
			return fmt.Errorf("refusing to follow a redirect to %s://%s with the token: set the Artifactory URL to the address it redirects to",
				req.URL.Scheme, req.URL.Host)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &Source{base: u, token: token, http: c, maxTotal: MaxTotalBytes}, nil
}

// Base is the Artifactory base URL, without a trailing slash.
func (s *Source) Base() string { return s.base.String() }

// sameOrigin reports whether u has base's scheme, host and port (default ports filled in).
func sameOrigin(base, u *url.URL) bool {
	port := func(x *url.URL) string {
		if p := x.Port(); p != "" {
			return p
		}
		if x.Scheme == "https" {
			return "443"
		}
		return "80"
	}
	return base.Scheme == u.Scheme && strings.EqualFold(base.Hostname(), u.Hostname()) && port(base) == port(u)
}

// authorize sets the token's header: X-JFrog-Art-Api for a legacy API key (they start with AKCp), else a bearer
// token (access and reference tokens).
func (s *Source) authorize(req *http.Request) {
	if strings.HasPrefix(s.token, "AKCp") {
		req.Header.Set("X-JFrog-Art-Api", s.token)
		return
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
}

// get reads base/path?query into out, reading at most limit bytes.
func (s *Source) get(ctx context.Context, path string, query url.Values, limit int64, out any) error {
	// path is escaped already (names in it went through url.PathEscape).
	u := *s.base
	u.RawPath = s.base.EscapedPath() + "/" + path
	p, err := url.PathUnescape(u.RawPath)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	u.Path = p
	u.RawQuery = query.Encode()
	what := "GET " + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	req.Header.Set("Accept", "application/json")
	s.authorize(req)
	res, err := s.http.Do(req) //nolint:gosec // G704: the admin chooses the Artifactory server.
	if err != nil {
		return fmt.Errorf("%s: %w", what, s.scrub(err))
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		msg := s.errorMessage(res.Body)
		switch res.StatusCode {
		case http.StatusUnauthorized, http.StatusForbidden:
			return fmt.Errorf("%s: %w (HTTP %d%s): check the token and that it belongs to an Artifactory admin",
				what, ErrUnauthorized, res.StatusCode, msg)
		case http.StatusNotFound:
			return fmt.Errorf("%s: %w (HTTP 404%s)", what, ErrNotFound, msg)
		}
		return fmt.Errorf("%s: artifactory returned HTTP %d%s", what, res.StatusCode, msg)
	}
	limit = min(limit, s.maxTotal-s.read)
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return fmt.Errorf("%s: %w", what, s.scrub(err))
	}
	s.read += int64(len(b))
	if int64(len(b)) > limit {
		if s.read > s.maxTotal {
			return fmt.Errorf("%s: %w (more than %d bytes in all)", what, ErrTooLarge, s.maxTotal)
		}
		return fmt.Errorf("%s: %w (more than %d bytes)", what, ErrTooLarge, limit)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		// The decoder's message names a position or a type, not the content.
		return fmt.Errorf("%s: %w: %v", what, ErrMalformed, err) //nolint:errorlint // message only
	}
	if dec.More() {
		return fmt.Errorf("%s: %w: data after the JSON value", what, ErrMalformed)
	}
	return nil
}

// errorMessage is the message of an Artifactory error body ({"errors":[{"message":...}]}), cut short, of printable
// characters only and without the token, as ": message"; or "".
func (s *Source) errorMessage(body io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(body, 16<<10))
	var e struct {
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(b, &e) != nil || len(e.Errors) == 0 {
		return ""
	}
	m := strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, e.Errors[0].Message)
	m = strings.ReplaceAll(m, s.token, "[redacted]")
	if len(m) > 200 {
		m = m[:200] + "..."
	}
	if strings.TrimSpace(m) == "" {
		return ""
	}
	return ": " + strings.TrimSpace(m)
}

// scrub removes the token from an error's message (a transport error quotes the URL, which never holds it, but this
// keeps the promise without relying on that).
func (s *Source) scrub(err error) error {
	if msg := err.Error(); strings.Contains(msg, s.token) {
		return errors.New(strings.ReplaceAll(msg, s.token, "[redacted]"))
	}
	return err
}

// list reads a list endpoint: a JSON array, or an Access-style page {"<key>": [...], "cursor": "..."} whose cursor,
// while set, gives the next page. It stops at MaxItems entries and MaxPages pages, and on a cursor seen before.
func (s *Source) list(ctx context.Context, path, key string) ([]map[string]any, error) {
	var all []map[string]any
	seen := map[string]bool{}
	query := url.Values{}
	for page := 0; ; page++ {
		if page >= MaxPages {
			return nil, fmt.Errorf("GET %s: more than %d pages", path, MaxPages)
		}
		var raw json.RawMessage
		if err := s.get(ctx, path, query, MaxListBytes, &raw); err != nil {
			return nil, err
		}
		var items []map[string]any
		cursor := ""
		trimmed := bytes.TrimSpace(raw)
		switch {
		case len(trimmed) > 0 && trimmed[0] == '[':
			if err := decodeNumbers(trimmed, &items); err != nil {
				return nil, fmt.Errorf("GET %s: %w: %v", path, ErrMalformed, err) //nolint:errorlint // message only
			}
		case len(trimmed) > 0 && trimmed[0] == '{':
			var env map[string]json.RawMessage
			if err := json.Unmarshal(trimmed, &env); err != nil {
				return nil, fmt.Errorf("GET %s: %w: %v", path, ErrMalformed, err) //nolint:errorlint // message only
			}
			if err := decodeNumbers(env[key], &items); err != nil || env[key] == nil {
				return nil, fmt.Errorf("GET %s: %w: want a list or an object with %q", path, ErrMalformed, key)
			}
			if c, ok := env["cursor"]; ok {
				_ = json.Unmarshal(c, &cursor)
			}
		default:
			return nil, fmt.Errorf("GET %s: %w: want a JSON list", path, ErrMalformed)
		}
		for _, it := range items {
			if it == nil {
				return nil, fmt.Errorf("GET %s: %w: null entry", path, ErrMalformed)
			}
		}
		all = append(all, items...)
		if len(all) > MaxItems {
			return nil, fmt.Errorf("GET %s: more than %d entries", path, MaxItems)
		}
		if cursor == "" {
			return all, nil
		}
		if seen[cursor] {
			return nil, fmt.Errorf("GET %s: %w: the page cursor repeats", path, ErrMalformed)
		}
		seen[cursor] = true
		query = url.Values{"cursor": {cursor}}
	}
}

func decodeNumbers(b []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(out)
}

// object reads one object, such as api/repositories/<key>.
func (s *Source) object(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	var m map[string]any
	if err := s.get(ctx, path, query, MaxObjectBytes, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("GET %s: %w: want a JSON object", path, ErrMalformed)
	}
	return m, nil
}

// Snapshot is what an import reads from Artifactory: each repository's, user's, group's and permission target's
// full configuration, as Artifactory returns it.
type Snapshot struct {
	Repositories []map[string]any
	Users        []map[string]any
	Groups       []map[string]any
	Permissions  []map[string]any
	// Missing are objects listed but gone (404) when read one by one, as "kind/name".
	Missing []string
}

// Read reads the whole configuration: the lists, then each entry.
func (s *Source) Read(ctx context.Context) (*Snapshot, error) {
	snap := &Snapshot{}
	type endpoint struct {
		kind, list, key, nameField, one string
		query                           url.Values
		into                            *[]map[string]any
	}
	for _, e := range []endpoint{
		{"repository", "api/repositories", "repositories", "key", "api/repositories/", nil, &snap.Repositories},
		{"user", "api/security/users", "users", "name", "api/security/users/", nil, &snap.Users},
		{"group", "api/security/groups", "groups", "name", "api/security/groups/", url.Values{"includeUsers": {"true"}}, &snap.Groups},
		{"permission", "api/v2/security/permissions", "permissions", "name", "api/v2/security/permissions/", nil, &snap.Permissions},
	} {
		items, err := s.list(ctx, e.list, e.key)
		if err != nil {
			if errors.Is(err, ErrNotFound) && e.kind == "repository" {
				return nil, fmt.Errorf("%w: is the URL Artifactory's base URL, such as https://artifactory.example.com/artifactory?", err)
			}
			return nil, err
		}
		seen := map[string]bool{}
		for _, it := range items {
			name, _ := it[e.nameField].(string)
			if name == "" || name == "." || name == ".." {
				return nil, fmt.Errorf("GET %s: %w: an entry without a valid %s", e.list, ErrMalformed, e.nameField)
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			obj, err := s.object(ctx, e.one+url.PathEscape(name), e.query)
			if errors.Is(err, ErrNotFound) {
				snap.Missing = append(snap.Missing, e.kind+"/"+name)
				continue
			}
			if err != nil {
				return nil, err
			}
			if got, _ := obj[e.nameField].(string); got == "" {
				obj[e.nameField] = name
			}
			*e.into = append(*e.into, obj)
		}
	}
	return snap, nil
}
