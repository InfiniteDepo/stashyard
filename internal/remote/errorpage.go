// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"bytes"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"
)

// Some upstreams answer a rate-limited or blocked client with HTTP 200 and an error page instead of the file asked
// for: Maven Central sends "Your ip has exceeded rate limits" as the body of an existing jar. Cached, such a page
// would replace a release that is then served for good. errorPage recognises the cases this small heuristic covers,
// and send treats them like a 429 (retried with backoff, never cached):
//
//   - a body under errorPageMaxPeek bytes that holds a known rate-limit text (rateLimitTexts), and
//   - a text/html or text/plain response for a path whose extension names a binary archive (binaryExts).
//
// It is not a content sniffer: anything else is left to the format's own checks (published digests).

// errorPageMaxPeek bounds the body read ahead of the caller to look for a rate-limit text.
const errorPageMaxPeek = 4096

// rateLimitTexts are lower-case texts of known rate-limit pages served with HTTP 200.
var rateLimitTexts = []string{
	"your ip has exceeded rate limits", // Maven Central (central.sonatype.org/faq/429-error)
}

// binaryExts are file extensions of binary archives and packages, which no upstream serves as text/html or
// text/plain.
var binaryExts = []string{
	".jar", ".war", ".ear", ".aar", ".zip", ".tgz", ".gz", ".bz2", ".xz", ".zst", ".tar", ".whl", ".egg",
	".nupkg", ".snupkg", ".gem", ".crate", ".deb", ".udeb", ".rpm", ".apk", ".conda", ".box", ".rz",
}

// errorPage reports why a 200 response to a GET for url is an error page rather than the file, or "". It may read
// up to errorPageMaxPeek bytes of resp.Body, which it replaces so the caller still reads the whole body.
func errorPage(url string, resp *http.Response) string {
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	// With a Content-Encoding, the type describes the decoded file (a .gz served as gzip-encoded text/plain).
	encoded := resp.Header.Get("Content-Encoding") != "" && !strings.EqualFold(resp.Header.Get("Content-Encoding"), "identity")
	if (ct == "text/html" || ct == "text/plain") && !encoded && binaryPath(url) {
		return "a " + ct + " page for a binary file"
	}
	// Only short bodies, or textual ones of unknown length, are worth peeking at: the known pages are a line or two.
	textual := ct == "" || strings.HasPrefix(ct, "text/")
	if resp.ContentLength > errorPageMaxPeek || (resp.ContentLength < 0 && !textual) {
		return ""
	}
	head, err := io.ReadAll(io.LimitReader(resp.Body, errorPageMaxPeek))
	resp.Body = &peekedBody{Reader: io.MultiReader(bytes.NewReader(head), resp.Body), rc: resp.Body}
	if err != nil {
		return "" // the read error resurfaces to the caller with the rest of the body
	}
	lower := bytes.ToLower(head)
	for _, s := range rateLimitTexts {
		if bytes.Contains(lower, []byte(s)) {
			return "a rate-limit page"
		}
	}
	return ""
}

// binaryPath reports whether url's path ends with a binary archive extension.
func binaryPath(url string) bool {
	p := url
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = strings.ToLower(path.Base(p))
	for _, e := range binaryExts {
		if strings.HasSuffix(p, e) {
			return true
		}
	}
	return false
}

// peekedBody replays the bytes errorPage read before the rest of the body.
type peekedBody struct {
	io.Reader
	rc io.ReadCloser
}

func (b *peekedBody) Close() error { return b.rc.Close() }
