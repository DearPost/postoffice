package office

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// Runs of failed checks of an own address, end to end (PROTOCOL.md,
// section 16.8).

// runWorld is a world whose offices close their epochs on the hour, while
// checks run at any time.
type runWorld struct {
	*ktWorld
	lastEpoch time.Time
}

// refusingWorld makes a.test, witnessed by w.test, with alice checked
// once while a.test answers; from then on a.test answers her history
// requests with 503 while it publishes and w.test cosigns. It counts the
// witness's report requests.
func refusingWorld(t *testing.T) (*runWorld, *client.Client, *histTamper, *atomic.Int64) {
	t.Helper()
	tp := &histTamper{}
	asked := &atomic.Int64{}
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: countWitnessAsks(asked)},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: tp.wrap},
	)
	tp.now = w.clk.Now
	alice := w.userAt("a.test", "alice@a.test", nil)
	witnessed(w, alice, "w.test")
	w.epoch()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	tp.status.Store(http.StatusServiceUnavailable)
	return &runWorld{w, w.clk.Now()}, alice, tp, asked
}

// runUntil lets the world run until at, its offices closing an epoch
// every hour on the hour.
func runUntil(t *testing.T, w *runWorld, at time.Time) {
	t.Helper()
	for next := w.lastEpoch.Add(time.Hour); !next.After(at); next = next.Add(time.Hour) {
		w.clk.Advance(next.Sub(w.clk.Now()))
		for _, n := range w.order {
			if err := w.offices[n].kt.closeEpoch(context.Background()); err != nil {
				t.Fatalf("close epoch of %s: %v", n, err)
			}
		}
		w.lastEpoch = next
	}
	if d := at.Sub(w.clk.Now()); d > 0 {
		w.clk.Advance(d)
	}
}

// checkAt lets the world run until at and then runs a check of alice's
// address with ctx. It reports whether the check raised the overdue alarm.
func checkAt(t *testing.T, w *runWorld, c *client.Client, ctx context.Context, at time.Time) (bool, error) {
	t.Helper()
	runUntil(t, w, at)
	return check(t, c, ctx)
}

// check runs a check of alice's address with ctx and reports whether it
// raised the overdue alarm.
func check(t *testing.T, c *client.Client, ctx context.Context) (bool, error) {
	t.Helper()
	_, err := c.Monitor(ctx, kt.Owner{})
	var alarm *kt.AlarmError
	if errors.As(err, &alarm) && !strings.Contains(alarm.Error(), "every check of its history has failed since") {
		t.Fatalf("alarm %v", alarm)
	}
	return alarm != nil, err
}

// A device whose checks run about once a day, a little more than RunBreak
// apart, raises the overdue alarm against an office that refuses its
// history while the log publishes: every gap counts, a day at most, and
// none ends the run. The alarm comes at the third failed check, when the
// run reaches 48 hours, if the witness holds a head from after that point.
// With checks a day and a minute apart, the run reaches 48 hours a minute
// before the third check, after the last epoch closed on the hour: the
// witness's head is just short, and the fourth check raises the alarm.
func TestKTDailyChecksAlarm(t *testing.T) {
	for _, tc := range []struct {
		name string
		gap  time.Duration
		want int
	}{
		{"24h", 24 * time.Hour, 3},
		{"24h1m", 24*time.Hour + time.Minute, 4},
		{"25h", 25 * time.Hour, 3},
		{"30h", 30 * time.Hour, 3},
		{"36h", 36 * time.Hour, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, alice, _, asked := refusingWorld(t)
			start := w.clk.Now()
			raised := 0
			for k := 1; k <= 6 && raised == 0; k++ {
				alarm, err := checkAt(t, w, alice, context.Background(), start.Add(time.Duration(k)*tc.gap))
				if err == nil {
					t.Fatal("refused check passed")
				}
				if alarm {
					raised = k
				}
			}
			if raised != tc.want {
				t.Fatalf("checks %v apart: the alarm came at failed check %d (0: never), want %d; witness asked %d times",
					tc.gap, raised, tc.want, asked.Load())
			}
			if n := asked.Load(); n < 1 || n > int64(tc.want-2) {
				t.Fatalf("witness asked %d times", n)
			}
		})
	}
}

// A device that failed one check and was then switched off for five days
// adds a day for the gap: back online, its first failure neither asks the
// witness nor raises the alarm, and with checks every 6 hours the alarm
// comes a day later, when its run reaches 48 hours.
func TestKTSwitchedOffAfterOneFailure(t *testing.T) {
	w, alice, _, asked := refusingWorld(t)
	first := w.clk.Now().Add(6 * time.Hour)
	if alarm, err := checkAt(t, w, alice, context.Background(), first); err == nil || alarm {
		t.Fatalf("first failed check: %v", err)
	}
	back := first.Add(5 * 24 * time.Hour)
	if alarm, err := checkAt(t, w, alice, context.Background(), back); err == nil || alarm {
		t.Fatalf("first failed check after five days off: %v", err)
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("witness asked %d times", n)
	}
	for k := 1; ; k++ {
		at := back.Add(time.Duration(k) * 6 * time.Hour)
		alarm, err := checkAt(t, w, alice, context.Background(), at)
		if err == nil {
			t.Fatal("refused check passed")
		}
		if at.Sub(back) < kt.OwnCheckOverdue-kt.RunBreak {
			if alarm {
				t.Fatalf("alarm %v after coming back", at.Sub(back))
			}
			continue
		}
		if !alarm {
			t.Fatalf("no alarm %v after coming back, the run at 48 hours", at.Sub(back))
		}
		break
	}
}

// offlineRT fails every request without reaching anyone while off, as a
// device without a network does.
type offlineRT struct {
	off  atomic.Bool
	next http.RoundTripper
}

func (o *offlineRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if o.off.Load() {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("network is unreachable")}
	}
	return o.next.RoundTrip(r)
}

func (o *offlineRT) CloseIdleConnections() {
	if c, ok := o.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

func offline(c *client.Client) *offlineRT {
	rt := &offlineRT{next: c.HTTP.Transport}
	if rt.next == nil {
		rt.next = http.DefaultTransport
	}
	c.HTTP = &http.Client{Transport: rt}
	return rt
}

// A device without a network, its app running and retrying every 6 hours,
// reaches nobody: those checks do not count. Back online, one 503 from an
// honest office (a restart) does not raise the alarm, and if the office
// kept refusing, the alarm would come 48 hours after that failure.
func TestKTOfflineChecksDoNotCount(t *testing.T) {
	w, alice, tp, asked := refusingWorld(t)
	tp.honest()
	rt := offline(alice)
	rt.off.Store(true)
	start := w.clk.Now()
	for k := 1; k <= 10; k++ {
		if _, err := checkAt(t, w, alice, context.Background(), start.Add(time.Duration(k)*6*time.Hour)); err == nil {
			t.Fatal("check without a network passed")
		}
	}
	rt.off.Store(false)
	tp.status.Store(http.StatusServiceUnavailable)
	back := start.Add(66 * time.Hour)
	if alarm, err := checkAt(t, w, alice, context.Background(), back); err == nil || alarm {
		t.Fatalf("one 503 after 60 hours offline: %v", err)
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("witness asked %d times", n)
	}
	for k := 1; ; k++ {
		at := back.Add(time.Duration(k) * 6 * time.Hour)
		alarm, _ := checkAt(t, w, alice, context.Background(), at)
		if at.Sub(back) < kt.OwnCheckOverdue {
			if alarm {
				t.Fatalf("alarm %v into the run", at.Sub(back))
			}
			continue
		}
		if !alarm {
			t.Fatal("no alarm 48 hours into the run")
		}
		break
	}
}

// A post office that does not let one device connect at all, while the
// device's network works, cannot keep the device's checks from counting:
// a check that reached no host asks the witness, once a day, whether the
// device has a network, and its answer makes the check count.
func TestKTUnreachableOfficeStillCounts(t *testing.T) {
	w, alice, tp, asked := refusingWorld(t)
	tp.honest()
	alice.HTTP = &http.Client{Transport: &blockHost{
		host: strings.TrimPrefix(w.offices["a.test"].base, "http://"),
		next: http.DefaultTransport.(*http.Transport).Clone(),
	}}
	start := w.clk.Now()
	raised := time.Duration(0)
	for k := 1; k <= 24 && raised == 0; k++ {
		at := start.Add(time.Duration(k) * 6 * time.Hour)
		if alarm, _ := checkAt(t, w, alice, context.Background(), at); alarm {
			raised = at.Sub(start)
		}
	}
	// The witness answers on the first check and then once a day: each
	// answer counts a day, and the third ends the run's 48 hours.
	if raised == 0 || raised > 4*24*time.Hour {
		t.Fatalf("alarm after %v; witness asked %d times", raised, asked.Load())
	}
	if n := asked.Load(); n > 4 {
		t.Fatalf("witness asked %d times in %v", n, raised)
	}
}

// blockHost fails every request to one host as a network that lets none
// through to it would, and sends the others on, each check on new
// connections.
type blockHost struct {
	host string
	next *http.Transport
}

func (b *blockHost) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host == b.host {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("network is unreachable")}
	}
	return b.next.RoundTrip(r)
}

func (b *blockHost) CloseIdleConnections() { b.next.CloseIdleConnections() }

// A check the caller stops before its requests time out does not count,
// and asks no witness: an app closed, or background time the system took
// back, is not a post office that hides.
func TestKTStoppedChecksDoNotCount(t *testing.T) {
	var hang atomic.Bool
	var asked atomic.Int64
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: countWitnessAsks(&asked)},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: tarpit(&hang)},
	)
	alice := w.userAt("a.test", "alice@a.test", nil)
	alice.Timeout = 10 * time.Second
	witnessed(w, alice, "w.test")
	w.epoch()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	hang.Store(true)
	rw := &runWorld{w, w.clk.Now()}
	start := w.clk.Now()
	for k := 1; k <= 16; k++ {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(50*time.Millisecond, cancel)
		alarm, err := checkAt(t, rw, alice, ctx, start.Add(time.Duration(k)*6*time.Hour))
		cancel()
		if err == nil || alarm {
			t.Fatalf("stopped check %d: %v", k, err)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Fatalf("witness asked %d times after stopped checks", n)
	}
}

// tarpit holds history requests open, never answering, while hang is set.
func tarpit(hang *atomic.Bool) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if hang.Load() && strings.HasPrefix(r.URL.Path, "/v0/kt/history/") {
				<-r.Context().Done()
				return
			}
			h.ServeHTTP(rw, r)
		})
	}
}

// A post office that holds the history request open fails a check that
// has a deadline at half of it, so the witness has the other half: the
// alarm comes on schedule, and every check ends before its deadline.
func TestKTHistoryTarpitDeadline(t *testing.T) {
	var hang atomic.Bool
	var asked atomic.Int64
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: countWitnessAsks(&asked)},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: tarpit(&hang)},
	)
	alice := w.userAt("a.test", "alice@a.test", nil) // requests time out after kt.RequestTimeout
	witnessed(w, alice, "w.test")
	w.epoch()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	hang.Store(true)
	const budget = 4 * time.Second
	rw := &runWorld{w, w.clk.Now()}
	start := w.clk.Now()
	raised := time.Duration(0)
	for k := 1; k <= 10 && raised == 0; k++ {
		at := start.Add(time.Duration(k) * 6 * time.Hour)
		runUntil(t, rw, at)
		// The deadline starts with the check, after the epochs closed.
		ctx, cancel := context.WithTimeout(context.Background(), budget)
		began := time.Now()
		alarm, err := check(t, alice, ctx)
		took := time.Since(began)
		cancel()
		if err == nil {
			t.Fatal("check against a tarpit passed")
		}
		// The history request gets half the time, and the witness answers
		// within the other half: the check ends before its deadline.
		if took >= budget {
			t.Fatalf("a check with a %v deadline took %v", budget, took)
		}
		if alarm {
			raised = at.Sub(start)
		}
	}
	// The first failed check is 6 hours in; the run reaches 48 hours at
	// the ninth, where the witness's head is fresh.
	if raised != 6*time.Hour+kt.OwnCheckOverdue {
		t.Fatalf("alarm after %v, want %v; witness asked %d times", raised, 6*time.Hour+kt.OwnCheckOverdue, asked.Load())
	}
	if n := asked.Load(); n != 1 {
		t.Fatalf("witness asked %d times", n)
	}
}

// hangingWitness holds every request to the witness's report open
// without answering while hang is set, and counts them.
func hangingWitness(hang *atomic.Bool, asked *atomic.Int64) func(http.Handler) http.Handler {
	return func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/v0/kt/witness/") {
				asked.Add(1)
				if hang.Load() {
					<-r.Context().Done()
					return
				}
			}
			h.ServeHTTP(rw, r)
		})
	}
}

// A witness the device reaches but that never answers is asked again at
// the next failed check 5 hours or more later: not a day later, so that a
// witness that cannot answer for a while does not hold the alarm off for
// days, and not at a check sooner, as it saw the request all the same
// (sections 14 and 16.8).
func TestKTHangingWitnessRetried(t *testing.T) {
	var hang atomic.Bool
	var asked atomic.Int64
	tp := &histTamper{}
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: hangingWitness(&hang, &asked)},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}, wrap: tp.wrap},
	)
	tp.now = w.clk.Now
	alice := w.userAt("a.test", "alice@a.test", nil)
	alice.Timeout = 300 * time.Millisecond
	witnessed(w, alice, "w.test")
	w.epoch()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	rw := &runWorld{w, w.clk.Now()}
	tp.status.Store(http.StatusServiceUnavailable)
	hang.Store(true)
	start := w.clk.Now()
	// Four days of checks every 6 hours: the run reaches 48 hours after
	// two days, and from then on the witness is needed at every check.
	var first int
	for k := 1; k <= 16; k++ {
		n := asked.Load()
		if alarm, err := checkAt(t, rw, alice, context.Background(), start.Add(time.Duration(k)*6*time.Hour)); err == nil || alarm {
			t.Fatalf("check %d against a hiding office with a silent witness: %v", k, err)
		}
		switch {
		case asked.Load() > n && first == 0:
			first = k
		case asked.Load() == n && first != 0:
			t.Fatalf("check %d, 6 hours after the silent witness was last asked, did not ask it", k)
		}
	}
	if first == 0 || first > 9 {
		t.Fatalf("the silent witness was first asked at check %d", first)
	}
	// A check an hour later does not ask it again; one 5 hours after the
	// last ask does.
	last := start.Add(16 * 6 * time.Hour)
	n := asked.Load()
	if _, err := checkAt(t, rw, alice, context.Background(), last.Add(time.Hour)); err == nil {
		t.Fatal("check against a hiding office passed")
	}
	if asked.Load() != n {
		t.Fatal("the silent witness was asked again an hour after it was last asked")
	}
	if _, err := checkAt(t, rw, alice, context.Background(), last.Add(5*time.Hour)); err == nil {
		t.Fatal("check against a hiding office passed")
	}
	if asked.Load() != n+1 {
		t.Fatal("the silent witness was not asked again 5 hours after it was last asked")
	}
}

// When no check of the device's own address has passed for a week, the
// client says so: a quiet notice, not an alarm. A passed check ends it.
func TestKTUncheckedNotice(t *testing.T) {
	w, alice, tp, _ := refusingWorld(t)
	start := w.clk.Now()
	for k := 1; k <= 7; k++ {
		if _, err := checkAt(t, w, alice, context.Background(), start.Add(time.Duration(k)*23*time.Hour)); err == nil {
			t.Fatal("refused check passed")
		}
		if d, err := alice.Unchecked(); err != nil || d != 0 {
			t.Fatalf("notice %v (%v) %v after the last passed check", d, err, w.clk.Now().Sub(start))
		}
	}
	runUntil(t, w, start.Add(kt.UncheckedNotice))
	if d, err := alice.Unchecked(); err != nil || d != kt.UncheckedNotice {
		t.Fatalf("notice %v (%v) a week after the last passed check", d, err)
	}
	tp.honest()
	if _, err := check(t, alice, context.Background()); err != nil {
		t.Fatal(err)
	}
	if d, err := alice.Unchecked(); err != nil || d != 0 {
		t.Fatalf("notice %v (%v) after a passed check", d, err)
	}
}

// A check whose deadline ends while the device waits for a witness, after
// the office could not be reached, does not count. The witness gave no
// answer, so it is asked again at the next check 5 hours or more later,
// not sooner: it may have seen the request.
func TestKTDeadlineDuringWitness(t *testing.T) {
	var hang atomic.Bool
	var asked atomic.Int64
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: hangingWitness(&hang, &asked)},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	alice := w.userAt("a.test", "alice@a.test", nil)
	witnessed(w, alice, "w.test")
	w.epoch()
	if _, err := alice.Monitor(context.Background(), kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	alice.HTTP = &http.Client{Transport: &blockHost{
		host: strings.TrimPrefix(w.offices["a.test"].base, "http://"),
		next: http.DefaultTransport.(*http.Transport).Clone(),
	}}
	hang.Store(true)
	rw := &runWorld{w, w.clk.Now()}
	start := w.clk.Now()
	before := asked.Load()
	for k := 1; k <= 8; k++ {
		runUntil(t, rw, start.Add(time.Duration(k)*6*time.Hour))
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		alarm, err := check(t, alice, ctx)
		cancel()
		if err == nil || alarm {
			t.Fatalf("check %d: %v", k, err)
		}
	}
	if n := asked.Load() - before; n != 8 {
		t.Fatalf("the witness was asked %d times in 8 checks 6 hours apart, want at each", n)
	}
	runUntil(t, rw, start.Add(8*6*time.Hour+time.Hour))
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	_, _ = check(t, alice, ctx)
	cancel()
	if n := asked.Load() - before; n != 8 {
		t.Fatal("the witness was asked again an hour after the last ask")
	}
	data, err := alice.KT.Export()
	if err != nil {
		t.Fatal(err)
	}
	var st kt.State
	if err := dearpost.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	if o := st.Own[alice.Device.Address]; o.FailSince != 0 {
		t.Fatalf("checks cut off while the witness was asked counted: %+v", o)
	}
}
