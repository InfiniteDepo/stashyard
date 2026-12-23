// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/infinitedepo/stashyard/internal/config"
)

// stdin is read for passwords; tests replace it.
var stdin io.Reader = os.Stdin

// credentials is what `stashyard login` saves.
type credentials struct {
	URL   string `json:"url"`
	Token string `json:"token"`
}

func credentialsPath(lookup config.LookupEnv) (string, error) {
	if p, ok := lookup(config.EnvPrefix + "CREDENTIALS"); ok && p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "stashyard", "credentials.json"), nil
}

// client talks to a node's REST API.
type client struct {
	base  string
	token string
	http  *http.Client
}

// clientFlags adds -url and -token to fs; resolve fills them from the environment and saved credentials.
type clientFlags struct {
	url, token *string
}

func addClientFlags(fs *flag.FlagSet) clientFlags {
	// No backquotes in the usage: the flag package would print the quoted text as the flag's argument name.
	return clientFlags{
		url:   fs.String("url", "", "server URL (env: STASHYARD_URL; default: saved by stashyard login)"),
		token: fs.String("token", "", "API key (env: STASHYARD_TOKEN; default: saved by stashyard login)"),
	}
}

func (f clientFlags) client(lookup config.LookupEnv) (*client, error) {
	c := &client{base: *f.url, token: *f.token, http: &http.Client{Timeout: 60 * time.Second}}
	if c.base == "" {
		c.base, _ = lookup(config.EnvPrefix + "URL")
	}
	if c.token == "" {
		c.token, _ = lookup(config.EnvPrefix + "TOKEN")
	}
	if c.base == "" || c.token == "" {
		if p, err := credentialsPath(lookup); err == nil {
			if b, err := os.ReadFile(p); err == nil { //nolint:gosec // G304: the user's own credentials file.
				var saved credentials
				if json.Unmarshal(b, &saved) == nil {
					if c.base == "" {
						c.base = saved.URL
					}
					if c.token == "" && strings.TrimSuffix(saved.URL, "/") == strings.TrimSuffix(c.base, "/") {
						c.token = saved.Token
					}
				}
			}
		}
	}
	if c.base == "" {
		return nil, errors.New("no server: pass -url, set STASHYARD_URL or run `stashyard login`")
	}
	c.base = strings.TrimSuffix(c.base, "/")
	return c, nil
}

type apiError struct {
	Status int
	Msg    string
}

func (e *apiError) Error() string { return fmt.Sprintf("server returned %d: %s", e.Status, e.Msg) }

// do sends a request and decodes a JSON response into out (if non-nil), or copies the raw body to raw.
// upload is a request body sent as it is, such as an uploaded file.
type upload struct{ r io.Reader }

func (c *client) do(ctx context.Context, method, path string, body any, out any, raw io.Writer) error {
	var rd io.Reader
	ctype := "application/json"
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
		ctype = "application/yaml"
	case upload:
		rd = b.r
		ctype = "application/octet-stream"
	default:
		j, err := json.Marshal(b)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd) //nolint:gosec // G704: the user chooses the server.
	if err != nil {
		return err
	}
	if rd != nil {
		req.Header.Set("Content-Type", ctype)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	res, err := c.http.Do(req) //nolint:gosec // G704: as above.
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode >= 300 {
		var e struct{ Error string }
		b, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
		if json.Unmarshal(b, &e) != nil || e.Error == "" {
			e.Error = strings.TrimSpace(string(b))
		}
		return &apiError{Status: res.StatusCode, Msg: e.Error}
	}
	if raw != nil {
		_, err = io.Copy(raw, res.Body)
		return err
	}
	if out != nil && res.StatusCode != http.StatusNoContent {
		return json.NewDecoder(res.Body).Decode(out)
	}
	return nil
}

// printJSON writes v indented, for humans and for jq.
func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// readSecret reads a password: without echo from a terminal, or one line from piped input.
func readSecret(prompt string, stderr io.Writer) (string, error) {
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) { //nolint:gosec // G115: file descriptors fit in int.
		_, _ = fmt.Fprint(stderr, prompt)
		b, err := term.ReadPassword(int(f.Fd())) //nolint:gosec // G115: as above.
		_, _ = fmt.Fprintln(stderr)
		return string(b), err
	}
	line, err := bufio.NewReader(stdin).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// login signs in with a username and password, creates an API key and saves it for later commands.
func login(ctx context.Context, args []string, stdout, stderr io.Writer, lookup config.LookupEnv) error {
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(stderr)
	server := fs.String("url", "", "server URL, e.g. https://registry.example.org (env: STASHYARD_URL)")
	user := fs.String("username", "", "username (env: USER)")
	name := fs.String("name", "", "name of the API key (default: stashyard-cli on <host>)")
	expires := fs.String("expires", "", "key lifetime, e.g. 90d (default: the server default)")
	print := fs.Bool("print", false, "print the key instead of saving it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *server == "" {
		*server, _ = lookup(config.EnvPrefix + "URL")
	}
	if *server == "" {
		return errors.New("pass -url or set STASHYARD_URL")
	}
	if *user == "" {
		*user, _ = lookup("USER")
	}
	if *name == "" {
		host, _ := os.Hostname()
		*name = "stashyard-cli on " + host
	}
	base := strings.TrimSuffix(*server, "/")
	bu, err := url.Parse(base)
	if err != nil || bu.Host == "" || (bu.Scheme != "http" && bu.Scheme != "https") {
		return fmt.Errorf("-url %q: want an http or https URL, e.g. https://registry.example.org", *server)
	}
	if bu.Scheme == "http" && !loopback(bu.Hostname()) {
		_, _ = fmt.Fprintf(stderr, "warning: %s is not https: the password and the new API key cross the network unencrypted\n", base)
	}
	pass, err := readSecret("Password for "+*user+": ", stderr)
	if err != nil {
		return err
	}
	// Hardening: the password, the session and the key go to base's host only. A redirect elsewhere (or from https
	// to http) is refused rather than followed, and the session cookie is sent back to base's host only.
	jar := &cookieJar{base: bu}
	hc := &http.Client{Timeout: 60 * time.Second, Jar: jar, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if !sameServer(bu, req.URL) {
			return fmt.Errorf("refusing to follow a redirect to %s://%s: sign in with -url set to the server's address",
				req.URL.Scheme, req.URL.Host)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}}
	body, _ := json.Marshal(map[string]string{"username": *user, "password": pass})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("sign-in failed (HTTP %d)", res.StatusCode)
	}
	in := map[string]any{"name": *name}
	if *expires != "" {
		in["expiresIn"] = *expires
	}
	body, _ = json.Marshal(in)
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/tokens", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Stashyard-Request", "1")
	res, err = hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	var key struct {
		Secret    string     `json:"secret"`
		ExpiresAt *time.Time `json:"expiresAt"`
		Error     string     `json:"error"`
	}
	_ = json.NewDecoder(res.Body).Decode(&key)
	if res.StatusCode != http.StatusCreated {
		return fmt.Errorf("create key: HTTP %d: %s", res.StatusCode, key.Error)
	}
	// End the browserless session; the key is what we keep.
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/auth/logout", nil)
	req.Header.Set("X-Stashyard-Request", "1")
	if res, err := hc.Do(req); err == nil {
		_ = res.Body.Close()
	}
	if *print {
		_, _ = fmt.Fprintln(stdout, key.Secret)
		return nil
	}
	p, err := credentialsPath(lookup)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(credentials{URL: base, Token: key.Secret}, "", "  ")
	if err := writePrivate(p, b); err != nil {
		return err
	}
	exp := "never"
	if key.ExpiresAt != nil {
		exp = key.ExpiresAt.Format(time.DateOnly)
	}
	_, _ = fmt.Fprintf(stdout, "Signed in to %s as %s. API key saved to %s (expires %s).\n", base, *user, p, exp)
	return nil
}

// cookieJar keeps the session cookie for the login exchange only, and for the server only (sameServer).
type cookieJar struct {
	base    *url.URL
	cookies []*http.Cookie
}

func (j *cookieJar) SetCookies(u *url.URL, cs []*http.Cookie) {
	if sameServer(j.base, u) {
		j.cookies = append(j.cookies, cs...)
	}
}

func (j *cookieJar) Cookies(u *url.URL) []*http.Cookie {
	if !sameServer(j.base, u) {
		return nil
	}
	return j.cookies
}

// defaultPort is the port of a URL with scheme and no explicit port.
func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// sameServer reports whether u is on the server at base: the same hostname, and the same port once default ports
// are filled in, or, for an upgrade from base's http on its default port, https on its default port. A move from
// https to http is never the same server.
func sameServer(base, u *url.URL) bool {
	if !strings.EqualFold(base.Hostname(), u.Hostname()) || (base.Scheme == "https" && u.Scheme != "https") {
		return false
	}
	port := func(x *url.URL) string {
		if p := x.Port(); p != "" {
			return p
		}
		return defaultPort(x.Scheme)
	}
	if port(base) == port(u) {
		return true
	}
	return base.Scheme == "http" && u.Scheme == "https" && port(base) == "80" && port(u) == "443"
}

// loopback reports whether host (a URL's hostname) is this machine: localhost or a loopback address.
func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// writePrivate writes b to p readable by its owner only (0600), also when p already exists with other permissions:
// it writes a new file next to p and renames it over p.
func writePrivate(p string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".*") // created 0600
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }() // fails harmlessly once renamed
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), p)
}
