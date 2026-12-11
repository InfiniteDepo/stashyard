// SPDX-License-Identifier: Apache-2.0

// Command fakeupstream is a programmable upstream file server for multi-node tests. Tests seed files and read
// per-path request counts over a small control API; Stashyard nodes fetch the files like any upstream.
//
//	PUT /_seed/<path>?delay=500ms   store the request body as <path>, served after an optional delay
//	GET /_hits/<path>               number of GET requests for <path>, as plain text
//	GET /files/<path>               the seeded file (404 if not seeded)
package main

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type file struct {
	data  []byte
	delay time.Duration
}

type server struct {
	mu    sync.Mutex
	files map[string]file
	hits  map[string]int
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/_seed/"):
		p := strings.TrimPrefix(r.URL.Path, "/_seed/")
		data, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var delay time.Duration
		if d := r.URL.Query().Get("delay"); d != "" {
			if delay, err = time.ParseDuration(d); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		s.mu.Lock()
		s.files[p] = file{data: data, delay: delay}
		s.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/_hits/"):
		p := strings.TrimPrefix(r.URL.Path, "/_hits/")
		s.mu.Lock()
		n := s.hits[p]
		s.mu.Unlock()
		_, _ = fmt.Fprint(w, n)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/files/"):
		p := strings.TrimPrefix(r.URL.Path, "/files/")
		s.mu.Lock()
		s.hits[p]++
		f, ok := s.files[p]
		s.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		time.Sleep(f.delay)
		w.Header().Set("Content-Length", fmt.Sprint(len(f.data)))
		_, _ = w.Write(f.data)
	case r.URL.Path == "/healthz":
		w.WriteHeader(http.StatusOK)
	default:
		http.NotFound(w, r)
	}
}

func main() {
	addr := ":8080"
	if v := os.Getenv("ADDR"); v != "" {
		addr = v
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           &server{files: map[string]file{}, hits: map[string]int{}},
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Print("fake upstream listening")
	log.Fatal(srv.ListenAndServe())
}
