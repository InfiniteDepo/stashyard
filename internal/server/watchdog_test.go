// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
	"testing"
	"time"
)

const testStall = 300 * time.Millisecond

// serve runs a Server with opts and h on a local port until the test ends, and returns its address.
func serve(t *testing.T, opts Options, h http.HandlerFunc) string {
	t.Helper()
	s := New(opts)
	s.Mux().Handle("/", h)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = s.Serve(ctx, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String()
}

func stallOpts() Options {
	return Options{ShutdownTimeout: time.Second, ReadHeaderTimeout: time.Second, StallTimeout: testStall,
		StallMinBytes: 1 << 10}
}

// dialSmall connects with a small receive buffer, so a client that does not read stops the server's writes soon.
func dialSmall(t *testing.T, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) { serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096) })
		return errors.Join(err, serr)
	}}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// result waits for the handler's outcome.
func result(t *testing.T, ch chan error, within time.Duration) error {
	t.Helper()
	select {
	case err := <-ch:
		return err
	case <-time.After(within):
		t.Fatalf("the handler still runs after %s", within)
		return nil
	}
}

func TestWatchdogCutsOffAReaderThatStops(t *testing.T) {
	ch := make(chan error, 1)
	addr := serve(t, stallOpts(), func(w http.ResponseWriter, _ *http.Request) {
		_, err := io.Copy(w, io.LimitReader(zeros{}, 1<<30))
		ch <- err
	})
	c := dialSmall(t, addr)
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n") // and never read
	if err := result(t, ch, 10*time.Second); err == nil {
		t.Fatal("1 GiB written to a client that reads nothing")
	}
}

func TestWatchdogCutsOffASlowBody(t *testing.T) {
	ch := make(chan error, 1)
	addr := serve(t, stallOpts(), func(_ http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(io.Discard, r.Body)
		ch <- err
	})
	c := dialSmall(t, addr)
	fmt.Fprintf(c, "PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n")
	go func() {
		// 10 bytes every 50 ms: data moves, but far below 1 KiB in 300 ms.
		for range 200 {
			if _, err := c.Write(make([]byte, 10)); err != nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	}()
	if err := result(t, ch, 5*time.Second); err == nil {
		t.Fatal("a body sent at 200 bytes/s was read to the end")
	}
}

// TestWatchdogIgnoresServerWork: time the handler spends on its own work, between writes or before reading, is
// not the client's.
func TestWatchdogIgnoresServerWork(t *testing.T) {
	addr := serve(t, stallOpts(), func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * testStall)
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(b[:10])
		http.NewResponseController(w).Flush()
		time.Sleep(3 * testStall)
		_, _ = w.Write(b[10:])
	})
	resp, err := http.Post("http://"+addr+"/", "text/plain", strings.NewReader(strings.Repeat("x", 100)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || len(b) != 100 {
		t.Fatalf("%d %d bytes %v", resp.StatusCode, len(b), err)
	}
}

// TestWatchdogAfterBodyEOF: once the body is read to the end, reading it again and then working longer than the
// stall timeout must not cancel the request.
func TestWatchdogAfterBodyEOF(t *testing.T) {
	addr := serve(t, stallOpts(), func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = r.Body.Read(make([]byte, 1)) // io.EOF again
		time.Sleep(10 * testStall)
		if err := r.Context().Err(); err != nil {
			http.Error(w, "canceled: "+err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, "done")
	})
	resp, err := http.Post("http://"+addr+"/", "text/plain", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if b, _ := io.ReadAll(resp.Body); resp.StatusCode != http.StatusOK || string(b) != "done" {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
}

// TestWatchdogLargeTransfers: a large upload and download at full speed pass, however long they take in all.
func TestWatchdogLargeTransfers(t *testing.T) {
	size := int64(1 << 30)
	if testing.Short() {
		size = 64 << 20
	}
	addr := serve(t, stallOpts(), func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			n, err := io.Copy(io.Discard, r.Body)
			if err != nil || n != size {
				http.Error(w, fmt.Sprint(n, err), http.StatusInternalServerError)
			}
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(size))
		_, _ = io.Copy(w, io.LimitReader(zeros{}, size))
	})
	req, _ := http.NewRequest(http.MethodPut, "http://"+addr+"/", io.LimitReader(zeros{}, size))
	req.ContentLength = size
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("upload: %v %v", resp, err)
	}
	_ = resp.Body.Close()
	resp, err = http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != size {
		t.Fatalf("download: %d bytes, %v", n, err)
	}
}

func TestIdleTimeout(t *testing.T) {
	opts := stallOpts()
	opts.IdleTimeout = 200 * time.Millisecond
	addr := serve(t, opts, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	c := dialSmall(t, addr)
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := br.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("an idle kept-alive connection: %v, want it closed", err)
	}
}

func TestLimitListener(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := limitListener(inner, 2)
	defer func() { _ = ln.Close() }()
	for range 3 {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
	}
	a, _ := ln.Accept()
	b, _ := ln.Accept()
	third := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		third <- c
	}()
	select {
	case <-third:
		t.Fatal("a third connection accepted with two open")
	case <-time.After(200 * time.Millisecond):
	}
	_ = a.Close()
	_ = a.Close() // a second Close frees nothing more
	select {
	case c := <-third:
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the third connection is not accepted once one closed")
	}
	_ = b.Close()
	_ = ln.Close()
	if _, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("Accept after Close: %v", err)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}
