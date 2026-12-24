package pushgw

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"time"
)

// Provider delivers a signal to one device through Apple's or Google's push
// service: an empty "check your mail", or the notice t.Notice.
type Provider interface {
	// Send delivers one signal. It never logs the token.
	Send(ctx context.Context, t Target) Outcome
	// Accepts reports whether the provider serves this app and environment.
	Accepts(app string, sandbox bool) bool
}

// Result of one delivery attempt.
type Result int

const (
	// Delivered: the push service accepted the signal.
	Delivered Result = iota
	// Gone: the token is no longer valid. Every handle for it is useless
	// and the post office forgets it.
	Gone
	// Retry: a temporary failure. Try again after Outcome.RetryAfter at
	// the earliest.
	Retry
	// Failed: a failure that is not about the token and that a retry soon
	// will not fix, such as a configuration error at the gateway. The
	// signal is tried again much later; the operator sees it in the log.
	Failed
)

// Outcome of one delivery attempt.
type Outcome struct {
	Result     Result
	RetryAfter time.Duration
	Since      time.Time // Gone: when the push service says the token became invalid; zero if unknown
	Reason     string    // the push service's reason code, safe to log
	// Outage: the failure is not about this device but about the push
	// service or the way to it (network, server errors, authentication).
	Outage bool
}

// maxRetryAfter caps what a push service may ask us to wait.
const maxRetryAfter = time.Hour

// parseRetryAfter reads a Retry-After header given in seconds.
func parseRetryAfter(h http.Header) time.Duration {
	if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s > 0 {
		return min(time.Duration(s)*time.Second, maxRetryAfter)
	}
	return 0
}

func contains(list []string, s string) bool { return slices.Contains(list, s) }
