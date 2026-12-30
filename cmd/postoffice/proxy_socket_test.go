package main

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The office serves the same API on the reverse proxy's socket as on
// -listen, replaces a socket left by a crash, and removes it at the end. A
// socket it cannot open costs nobody anything: it says so and serves on
// -listen.
func TestProxySocket(t *testing.T) {
	dir, err := os.MkdirTemp("", "p") // short: a socket's path has a limit
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	left, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	left.SetUnlinkOnClose(false)
	left.Close()

	ready := func(network, addr string) bool {
		c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, addr)
			}}}
		resp, err := c.Get("http://office/readyz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	for _, socket := range []string{path, filepath.Join(dir, "missing", "s")} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := l.Addr().String()
		l.Close()
		var logs lockedBuffer
		o, err := parseFlags([]string{"-domains", "a.test", "-api", "http://" + addr, "-listen", addr, "-proxy-listen", "unix:" + socket,
			"-registration", "closed", "-push-gateways", "none", "-cache", "64MiB", "-data", t.TempDir()}, noEnv)
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- run(o, slog.New(slog.NewTextHandler(&logs, nil))) }()
		for deadline := time.Now().Add(60 * time.Second); !ready("tcp", addr); time.Sleep(20 * time.Millisecond) {
			select {
			case err := <-done:
				t.Fatalf("the office ended: %v", err)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatal("the office does not serve on -listen")
			}
		}
		if socket == path {
			for deadline := time.Now().Add(10 * time.Second); !ready("unix", path); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the office does not serve on the socket")
				}
			}
			if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o660 {
				t.Fatalf("%v %v", fi, err)
			}
		} else {
			for deadline := time.Now().Add(10 * time.Second); !strings.Contains(logs.String(), "socket for the reverse proxy cannot be opened"); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("the failure was not logged: %s", logs.String())
				}
			}
		}
		if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(60 * time.Second):
			t.Fatal("the office did not stop")
		}
		if _, err := os.Lstat(socket); !os.IsNotExist(err) {
			t.Fatalf("the socket is still there: %v", err)
		}
	}
}
