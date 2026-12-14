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
// and send never caches them: a known rate-limit page is a 429 (waited out within the rate-limit wait), any other
// a failed attempt like a 502 (retried up to the attempts):
//
//   - a body that starts with a known rate-limit text (rateLimitTexts), or, for a binary archive or a checksum
//     file, holds one in its first errorPageMaxPeek bytes, and
//   - for a path whose extension names a binary archive (binaryExts): a body that starts with HTML markup, or a
//     text/html or text/plain answer whose first bytes are text. Archives start with binary magic numbers.
//
// It is not a content sniffer: anything else is left to the format's own checks (published digests).

// pageRateLimit is errorPage's answer for a known rate-limit page, the only page handled as a rate limit (429);
// the others are failed attempts (502).
const pageRateLimit = "a rate-limit page"

// errorPageMaxPeek bounds the body read ahead of the caller to look for a rate-limit text.
const errorPageMaxPeek = 4096

// rateLimitTexts are lower-case texts of known rate-limit pages served with HTTP 200.
var rateLimitTexts = []string{
	"your ip has exceeded rate limits", // Maven Central (central.sonatype.org/faq/429-error)
}

// binaryExts are file extensions of binary archives and packages, whose content is never text.
var binaryExts = []string{
	".jar", ".war", ".ear", ".aar", ".zip", ".tgz", ".gz", ".bz2", ".xz", ".zst", ".tar", ".whl", ".egg",
	".nupkg", ".snupkg", ".gem", ".crate", ".deb", ".udeb", ".rpm", ".apk", ".conda", ".box", ".rz",
}

// errorPage reports why a 200 response to a GET for url is an error page rather than the file, or "". It may read
// up to errorPageMaxPeek bytes of resp.Body, which it replaces so the caller still reads the whole body.
func errorPage(url string, resp *http.Response) string {
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	binary := binaryPath(url)
	// Only short bodies, textual ones of unknown length, and binaries' first bytes are worth peeking at: the known
	// pages are a line or two.
	textual := ct == "" || strings.HasPrefix(ct, "text/")
	if !binary && (resp.ContentLength > errorPageMaxPeek || (resp.ContentLength < 0 && !textual)) {
		return ""
	}
	head, err := io.ReadAll(io.LimitReader(resp.Body, errorPageMaxPeek))
	resp.Body = &peekedBody{Reader: io.MultiReader(bytes.NewReader(head), resp.Body), rc: resp.Body}
	if err != nil {
		return "" // the read error resurfaces to the caller with the rest of the body
	}
	if rateLimitPage(head, binary || checksumPath(url)) {
		return pageRateLimit
	}
	if !binary {
		return ""
	}
	// Archives start with binary magic numbers, never with HTML markup, whatever type they are served as.
	sniffed := http.DetectContentType(head)
	if strings.HasPrefix(sniffed, "text/html") {
		return "an HTML page for a binary file"
	}
	// Some servers label every unknown extension text/plain (Apache 2.2 did), so a binary file served as text is
	// only refused when its first bytes are text too. With a Content-Encoding, the type describes the decoded file.
	encoded := resp.Header.Get("Content-Encoding") != "" && !strings.EqualFold(resp.Header.Get("Content-Encoding"), "identity")
	if (ct == "text/html" || ct == "text/plain") && !encoded && strings.HasPrefix(sniffed, "text/") {
		return "a " + ct + " page for a binary file"
	}
	return ""
}

// rateLimitPage reports whether head is a known rate-limit page: it starts with a rate-limit text, or, for a file
// that cannot hold such a text (a binary archive or a checksum file), contains one. A document that merely mentions
// the text (a .pom describing a rate limiter) is not a page.
func rateLimitPage(head []byte, cannotHoldText bool) bool {
	lower := bytes.ToLower(bytes.TrimSpace(head))
	for _, s := range rateLimitTexts {
		if bytes.HasPrefix(lower, []byte(s)) || (cannotHoldText && bytes.Contains(lower, []byte(s))) {
			return true
		}
	}
	return false
}

// checksumPath reports whether url names a checksum file (.md5, .sha1, .sha256, .sha512).
func checksumPath(url string) bool {
	p := url
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	switch strings.ToLower(path.Ext(p)) {
	case ".md5", ".sha1", ".sha256", ".sha512":
		return true
	}
	return false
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
