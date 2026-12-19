package main

import (
	"io"
	stdlog "log"
	"log/slog"
	"net/http"
)

// The office never logs a client's IP address. Its own log lines name
// none; the standard library names them in the lines it writes for an
// HTTP server ("http: TLS handshake error from 203.0.113.5:4711", "http:
// panic serving ..."), so those go nowhere.

// quietServer gives s the error log of every HTTP server of the office:
// one that drops every line. The office logs panics of its handlers
// itself, without the address (office.Handler).
func quietServer(s *http.Server) *http.Server {
	s.ErrorLog = stdlog.New(io.Discard, "", 0)
	return s
}

// quietLogs makes log the default slog logger, for packages that log
// through it (the SMTP and LMTP engine logs its panics there, without the
// address), and sends the standard log package, where a server without
// an error log of its own would write, nowhere.
func quietLogs(log *slog.Logger) {
	slog.SetDefault(log)
	stdlog.SetOutput(io.Discard)
}
