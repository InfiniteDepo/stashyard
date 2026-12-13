// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/infinitedepo/stashyard/internal/httpx"
)

// TestStream: a streamed download that fails before its first bytes leave is an ordinary error response; one that
// fails later is aborted, so that the client sees a broken transfer rather than a short file that looks complete.
// Only a download written in full ends with the X-Report-Complete trailer, over chunked HTTP/1.1 and HTTP/2 alike.
func TestStream(t *testing.T) {
	a := &api{Log: slog.New(slog.DiscardHandler)}
	chunk := bytes.Repeat([]byte("x"), 100<<10) // more than the response buffer
	var write func(io.Writer) error
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header() // as the report and SBOM handlers do
		h.Set("Content-Type", "text/csv")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Content-Disposition", `attachment; filename="r.csv"`)
		a.stream(w, r, write)
	})
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		srv := httptest.NewUnstartedServer(h)
		srv.EnableHTTP2 = proto == "HTTP/2.0"
		srv.StartTLS()
		type response struct {
			StatusCode int
			Header     http.Header
			Trailer    http.Header
			Chunked    bool
		}
		get := func() (response, []byte, error) {
			t.Helper()
			res, err := srv.Client().Get(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = res.Body.Close() }()
			if res.Proto != proto {
				t.Fatalf("served over %s, want %s", res.Proto, proto)
			}
			b, err := io.ReadAll(res.Body)
			return response{res.StatusCode, res.Header, res.Trailer, slices.Contains(res.TransferEncoding, "chunked")}, b, err
		}

		write = func(w io.Writer) error {
			_, _ = w.Write([]byte("a few bytes, still buffered\n"))
			return fmt.Errorf("%w: early", httpx.ErrBadRequest)
		}
		res, body, err := get()
		if err != nil || res.StatusCode != http.StatusBadRequest || res.Header.Get("Content-Disposition") != "" ||
			res.Header.Get("Content-Type") != "application/json" || !bytes.Contains(body, []byte("early")) ||
			res.Header.Get("Trailer") != "" || res.Trailer.Get("X-Report-Complete") != "" {
			t.Errorf("%s, early error: %d %v %q, %v", proto, res.StatusCode, res.Header, body, err)
		}

		write = func(w io.Writer) error {
			_, _ = w.Write(chunk)
			return errors.New("the database went away")
		}
		res, body, err = get()
		if err == nil || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "text/csv" || len(body) >= 2*len(chunk) ||
			res.Trailer.Get("X-Report-Complete") != "" || res.Header.Get("X-Report-Complete") != "" {
			t.Errorf("%s, late error: %d %v, %d bytes, %v; want a broken transfer", proto, res.StatusCode, res.Header, len(body), err)
		}

		write = func(w io.Writer) error {
			_, err := w.Write(chunk)
			return err
		}
		res, body, err = get()
		if err != nil || res.StatusCode != http.StatusOK || !bytes.Equal(body, chunk) || res.Header.Get("Content-Disposition") == "" ||
			res.Trailer.Get("X-Report-Complete") != "true" || res.Header.Get("X-Report-Complete") != "" || res.Chunked != (proto == "HTTP/1.1") {
			t.Errorf("%s, success: %d %v, %d bytes, %v", proto, res.StatusCode, res.Header, len(body), err)
		}

		write = func(io.Writer) error { return nil }
		res, body, err = get()
		if err != nil || res.StatusCode != http.StatusOK || len(body) != 0 || res.Header.Get("Content-Type") != "text/csv" ||
			res.Trailer.Get("X-Report-Complete") != "true" {
			t.Errorf("%s, empty: %d %v, %d bytes, %v", proto, res.StatusCode, res.Header, len(body), err)
		}
		srv.Close()
	}
}
