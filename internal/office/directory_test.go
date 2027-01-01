package office

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// directoryWorld is a world whose offices have the keys of a directory and
// a file each in which their operators may put one.
type directoryWorld struct {
	*world
	signers []*dearpost.SigningKey
	keys    []dearpost.HybridPublicKey
	files   map[string]string // by primary domain, as logs
	logs    map[string]*lockedBuffer
}

// newDirectoryWorld starts one office for each group of domains.
func newDirectoryWorld(t *testing.T, offices ...[]string) *directoryWorld {
	t.Helper()
	x := &directoryWorld{files: map[string]string{}, logs: map[string]*lockedBuffer{}}
	x.signers, x.keys = directorySigners(t)
	groups := make([][][]string, len(offices))
	for i, domains := range offices {
		groups[i] = [][]string{domains}
	}
	x.world = newWorldOffices(t, func(_ *world, c *Config) {
		name := c.Domains[0]
		x.files[name], x.logs[name] = filepath.Join(t.TempDir(), "directory.cbor"), &lockedBuffer{}
		c.DirectoryKeys, c.DirectoryFile = x.keys, x.files[name]
		c.Logger = slog.New(slog.NewTextHandler(x.logs[name], &slog.HandlerOptions{Level: slog.LevelDebug}))
	}, groups...)
	return x
}

// directorySigners makes three directory keys.
func directorySigners(t *testing.T) (signers []*dearpost.SigningKey, keys []dearpost.HybridPublicKey) {
	t.Helper()
	for range 3 {
		k, err := dearpost.NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		signers, keys = append(signers, k), append(keys, k.Public())
	}
	return signers, keys
}

// goneKey is the domain key of gone.test, a post office that is not in the
// world.
var goneKey = sync.OnceValue(func() *dearpost.SigningKey {
	k, err := dearpost.NewSigningKey()
	if err != nil {
		panic(err)
	}
	return k
})

func (x *directoryWorld) keyOf(domain string) dearpost.HybridPublicKey {
	if domain == "gone.test" {
		return goneKey().Public()
	}
	return x.offices[domain].DomainKey()
}

// listing is a directory to sign. Each confirmer is a witness with the key of
// its office, and the witness of the others.
type listing struct {
	issued     time.Time
	valid      time.Duration // default the longest
	offices    []string
	confirmers []string
	signers    []int  // default two of the three keys
	operator   string // of all offices
}

func (x *directoryWorld) sign(l listing) []byte {
	x.t.Helper()
	if l.valid == 0 {
		l.valid = dearpost.MaxDirectoryValidity
	}
	if l.signers == nil {
		l.signers = []int{0, 2}
	}
	if l.operator == "" {
		l.operator = "Example Mail"
	}
	d := dearpost.Directory{V: dearpost.Version, Issued: uint64(l.issued.Unix()), ValidUntil: uint64(l.issued.Add(l.valid).Unix()), ConfirmedBy: l.confirmers}
	for _, c := range l.confirmers {
		d.Witnesses = append(d.Witnesses, dearpost.DirectoryWitness{Domain: c, Operator: l.operator, Key: x.keyOf(c)})
	}
	for _, o := range l.offices {
		i := slices.IndexFunc(l.confirmers, func(c string) bool { return c != o })
		d.Offices = append(d.Offices, dearpost.DirectoryOffice{Domains: []string{o}, DomainKeyFingerprint: x.keyOf(o).Fingerprint(), Country: "SK", Operator: l.operator,
			PrivacyPolicy: "https://" + o + "/privacy", Limits: "https://" + o + "/limits", AbuseContacts: []string{"abuse@" + o}, Witnesses: []string{l.confirmers[i]}})
	}
	data, err := dearpost.BuildDirectory(d)
	for _, i := range l.signers {
		if err == nil {
			data, err = dearpost.SignDirectory(data, x.signers[i])
		}
	}
	if err != nil {
		x.t.Fatal(err)
	}
	return data
}

// asAnswer is a signed directory as a post office answers it, with the
// confirmations given.
func (x *directoryWorld) asAnswer(data []byte, cs ...dearpost.DirectoryConfirmation) []byte {
	x.t.Helper()
	d, err := dearpost.ParseDirectory(data)
	if err != nil {
		x.t.Fatal(err)
	}
	c, err := d.WithConfirmations(cs...)
	if err != nil {
		x.t.Fatal(err)
	}
	return c.Answer()
}

// give puts a directory into the file of an office and lets it look.
func (x *directoryWorld) give(domain string, data []byte) {
	x.t.Helper()
	if err := os.WriteFile(x.files[domain], data, 0o600); err != nil {
		x.t.Fatal(err)
	}
	x.look(domain)
}

// look and ask do what Run does every minute and every hour.
func (x *directoryWorld) look(domain string) { x.offices[domain].directory.look(context.Background()) }
func (x *directoryWorld) ask(domain string) bool {
	return x.offices[domain].directory.ask(context.Background())
}

func (x *directoryWorld) held(domain string) *heldDirectory {
	x.t.Helper()
	held := x.offices[domain].directory.held.Load()
	if held == nil {
		x.t.Fatalf("%s holds no directory", domain)
	}
	return held
}

// get asks an office for its directory as anyone may.
func (x *directoryWorld) get(domain, method string, header http.Header) (*http.Response, []byte) {
	x.t.Helper()
	r, err := http.NewRequest(method, x.offices[domain].base+"/v0/directory", nil)
	if err != nil {
		x.t.Fatal(err)
	}
	if header != nil {
		r.Header = header
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		x.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		x.t.Fatal(err)
	}
	return resp, data
}

// answer is the directory an office answers with, as an app accepts it.
func (x *directoryWorld) answer(domain string) *dearpost.ConfirmedDirectory {
	x.t.Helper()
	resp, data := x.get(domain, http.MethodGet, nil)
	if resp.StatusCode != http.StatusOK {
		x.t.Fatalf("%s: %d %q", domain, resp.StatusCode, data)
	}
	d, err := dearpost.AcceptDirectory(data, x.keys, x.clk.Now(), nil)
	if err != nil {
		x.t.Fatalf("%s: %v", domain, err)
	}
	return d
}

// app is an app that follows the directory of an office.
func (x *directoryWorld) app(domain string) *client.DirectoryKeeper {
	return &client.DirectoryKeeper{Keys: x.keys, URL: x.offices[domain].base + "/v0/directory", Now: x.clk.Now}
}

// shows checks the list an app offers at registration after a fetch; no
// offices mean that it must offer none.
func (x *directoryWorld) shows(what string, app *client.DirectoryKeeper, offices ...string) {
	x.t.Helper()
	if err := app.Refresh(context.Background()); err != nil {
		x.t.Fatalf("%s: %v", what, err)
	}
	d, err := app.Registration()
	if len(offices) == 0 {
		if !errors.Is(err, client.ErrNoDirectory) {
			x.t.Fatalf("%s: the list is still offered (%v)", what, err)
		}
		return
	}
	if err != nil {
		x.t.Fatalf("%s: %v", what, err)
	}
	var got []string
	for _, o := range d.Offices {
		got = append(got, o.Domains...)
	}
	if !slices.Equal(got, offices) {
		x.t.Fatalf("%s: the app offers %q, want %q", what, got, offices)
	}
}

// peer makes an office answer for its directory with h, and with its own
// again if h is nil.
func (x *directoryWorld) peer(domain string, h http.HandlerFunc) {
	own := x.offices[domain].Handler()
	wrapped := http.Handler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if h != nil && r.URL.Path == "/v0/directory" {
			h(rw, r)
			return
		}
		own.ServeHTTP(rw, r)
	}))
	x.offices[domain].handler.Store(&wrapped)
}

func serveData(data []byte) http.HandlerFunc {
	return func(rw http.ResponseWriter, _ *http.Request) { rw.Write(data) }
}

// sql changes the database of a running office past it.
func (x *directoryWorld) sql(domain, query string) {
	x.t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(x.offices[domain].cfg.DataDir, "postoffice.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		x.t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query); err != nil {
		x.t.Fatal(err)
	}
}

// Two offices confirm a directory that goes to one of them, as the
// maintainers publish it, and an app follows it for most of a year.
func TestDirectoryIsConfirmedAndHandedOn(t *testing.T) {
	// One operator has several domains on one server: the directory may
	// name the office by any of them.
	x := newDirectoryWorld(t, []string{"a.test", "a2.test"}, []string{"b.test"})
	both := []string{"a2.test", "b.test"}
	for _, d := range []string{"a.test", "a2.test", "b.test"} {
		if resp, data := x.get(d, http.MethodGet, nil); resp.StatusCode != http.StatusNotFound || !bytes.Contains(data, []byte(dearpost.ErrCodeNotFound)) {
			t.Fatalf("%s without a directory: %d %q", d, resp.StatusCode, data)
		}
	}
	first := x.sign(listing{issued: x.clk.Now(), offices: both, confirmers: both})
	x.give("a.test", first)
	x.give("b.test", first)
	if n := len(x.answer("a.test").Confirmations); n != 1 {
		t.Fatalf("%d confirmations before the offices asked each other", n)
	}
	if x.ask("a.test") || x.ask("b.test") {
		t.Fatal("the same directory counts as a newer one")
	}
	for _, d := range []string{"a.test", "a2.test", "b.test"} {
		if n := len(x.answer(d).Confirmations); n != 2 {
			t.Fatalf("%s: %d confirmations", d, n)
		}
	}
	app := x.app("a2.test")
	x.shows("the first list", app, both...)

	// 300 days of weeks, with an hour between what the two offices do.
	for week := 1; week <= 43; week++ {
		x.clk.Advance(7*day - 2*time.Hour)
		x.look("b.test")
		x.clk.Advance(time.Hour)
		x.look("a.test")
		x.ask("a.test")
		x.clk.Advance(time.Hour)
		x.ask("b.test")
		x.shows(fmt.Sprintf("week %d", week), app, both...)
		for _, d := range []string{"a.test", "b.test"} {
			held := x.held(d)
			if len(held.Confirmations) != 2 || len(held.answer) > len(first)+12<<10 {
				t.Fatalf("week %d: %s holds %d confirmations, %d bytes", week, d, len(held.Confirmations), len(held.answer))
			}
			if left := time.Unix(int64(held.FreshUntil(x.clk.Now())), 0).Sub(x.clk.Now()); left < 22*day {
				t.Fatalf("week %d: %s counts as the newest for %v more", week, d, left)
			}
		}
	}

	// A new list without b.test is given to b.test only. It still confirms.
	x.give("b.test", x.sign(listing{issued: x.clk.Now(), offices: []string{"a2.test"}, confirmers: both}))
	x.clk.Advance(time.Minute)
	if !x.ask("a.test") {
		t.Fatal("a.test did not take over the newer list")
	}
	x.ask("b.test")
	for _, d := range []string{"a.test", "b.test"} {
		if got := x.answer(d); len(got.Offices) != 1 || len(got.Confirmations) != 2 {
			t.Fatalf("%s: %d offices, %d confirmations", d, len(got.Offices), len(got.Confirmations))
		}
	}
	x.clk.Advance(day)
	x.shows("a list that drops an office", app, "a2.test")

	// The old list in the files again, and a restart, change nothing.
	x.give("a.test", first)
	x.give("b.test", first)
	for _, d := range []string{"a.test", "b.test"} {
		want := x.held(d).answer
		x.restart(d, nil)
		if got := x.held(d); !bytes.Equal(got.answer, want) {
			t.Fatalf("%s: another answer after a restart: %d offices", d, len(got.Offices))
		}
		if !strings.Contains(x.logs[d].String(), "holds a newer directory") {
			t.Errorf("%s: nobody is told that the file is an old one", d)
		}
		x.restart(d, func(c *Config) { c.DirectoryFile = "" })
		if got := x.held(d); !bytes.Equal(got.answer, want) {
			t.Fatalf("%s: another answer after a restart without the file", d)
		}
	}
	x.ask("a.test")
	x.ask("b.test")
	x.clk.Advance(day)
	x.shows("after all that", app, "a2.test")
}

// With two confirmers it takes both. One that is away for three weeks is
// not noticed. One away for five only takes the list from new people, until
// it is back.
func TestDirectoryWithAConfirmerAway(t *testing.T) {
	x := newDirectoryWorld(t, []string{"a.test"}, []string{"b.test"})
	both := []string{"a.test", "b.test"}
	data := x.sign(listing{issued: x.clk.Now(), offices: both, confirmers: both})
	x.give("a.test", data)
	x.give("b.test", data)
	week := func(there bool) {
		x.clk.Advance(7 * day)
		x.look("a.test")
		if there {
			x.look("b.test")
		}
		x.ask("a.test")
	}
	for range 8 {
		week(true)
	}
	app := x.app("a.test")
	x.shows("both there", app, both...)
	for range 3 {
		week(false)
	}
	x.shows("away for three weeks", app, both...)
	week(false)
	week(false)
	x.shows("away for five weeks", app)
	if _, ok := app.Office("a.test"); !ok {
		t.Fatal("what the directory requires of a.test no longer holds")
	}
	x.look("b.test")
	x.ask("a.test")
	x.clk.Advance(day)
	x.shows("back", app, both...)
}

// Whatever another confirmer answers, the office keeps what it has, and
// the other confirmers are heard.
func TestDirectoryOfABadPeer(t *testing.T) {
	defer func(d time.Duration) { fedTimeout = d }(fedTimeout)
	fedTimeout = 2 * time.Second
	x := newDirectoryWorld(t, []string{"a.test"}, []string{"b.test"}, []string{"c.test"})
	three := []string{"a.test", "b.test", "c.test"}
	only := []string{"b.test"} // what every list that must not count says
	old := x.sign(listing{issued: x.clk.Now().Add(-time.Hour), offices: only, confirmers: three})
	x.give("a.test", x.sign(listing{issued: x.clk.Now(), offices: three, confirmers: three}))
	x.give("b.test", old)
	x.give("c.test", old)
	oldAnswer := x.held("b.test").answer

	newer := listing{issued: x.clk.Now().Add(time.Minute), offices: only, confirmers: three}
	with := func(change func(*listing)) []byte { l := newer; change(&l); return x.sign(l) }
	forger := *x
	forger.signers, _ = directorySigners(t)
	var sent atomic.Int64
	release := make(chan struct{})
	defer close(release)
	for _, c := range []struct {
		what string
		h    http.HandlerFunc
	}{
		{"garbage", serveData([]byte("<html>"))},
		{"nothing", serveData(nil)},
		{"an error", func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusInternalServerError) }},
		{"an older list", serveData(oldAnswer)},
		{"one signature", serveData(x.asAnswer(with(func(l *listing) { l.signers = []int{1} })))},
		{"keys of somebody else", serveData(x.asAnswer(forger.sign(newer)))},
		{"a list of the future", serveData(x.asAnswer(with(func(l *listing) { l.issued = l.issued.Add(day) })))},
		{"a list that ended", serveData(x.asAnswer(with(func(l *listing) { l.issued, l.valid = l.issued.Add(-3*time.Hour), time.Hour })))},
		{"no answer but the signed file", serveData(x.sign(newer))},
		{"bytes without end", func(rw http.ResponseWriter, _ *http.Request) {
			for chunk := make([]byte, 64<<10); ; {
				n, err := rw.Write(chunk)
				if sent.Add(int64(n)); err != nil {
					return
				}
			}
		}},
		{"a length beyond all bounds", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Length", "1000000000000")
			rw.WriteHeader(http.StatusOK)
		}},
		{"silence", func(http.ResponseWriter, *http.Request) { <-release }},
		{"half an answer and silence", func(rw http.ResponseWriter, _ *http.Request) {
			rw.Write(oldAnswer[:100])
			rw.(http.Flusher).Flush()
			<-release
		}},
	} {
		x.peer("b.test", c.h)
		before, start := x.held("a.test"), time.Now()
		if x.ask("a.test") {
			t.Fatalf("%s: taken for a newer directory", c.what)
		}
		if took := time.Since(start); took > 10*time.Second {
			t.Fatalf("%s: held the office up for %v", c.what, took)
		}
		if x.held("a.test") != before {
			t.Fatalf("%s: changed what the office holds", c.what)
		}
	}
	// Some of it lies in buffers between the two and was never read.
	if n := sent.Load(); n > dearpost.MaxConfirmedDirectorySize+16<<20 {
		t.Errorf("%d bytes taken from a peer without end", n)
	}
	if n := x.offices["a.test"].ktFed.mem.inUse(); n != 0 {
		t.Errorf("%d bytes of memory still counted", n)
	}

	// c.test has a newer list while b.test hangs.
	x.clk.Advance(time.Minute)
	x.peer("b.test", func(http.ResponseWriter, *http.Request) { <-release })
	x.give("c.test", x.sign(listing{issued: x.clk.Now(), offices: []string{"a.test", "c.test"}, confirmers: three}))
	if !x.ask("a.test") {
		t.Fatal("the office with the newer list was not heard")
	}
	if got := x.answer("a.test"); len(got.Offices) != 2 || len(got.Confirmations) != 2 {
		t.Fatalf("%d offices, %d confirmations", len(got.Offices), len(got.Confirmations))
	}
	// A confirmer that fails is worth one warning, not one an hour.
	x.peer("b.test", serveData(nil))
	for range 2 * directoryQuiet {
		x.ask("a.test")
	}
	if n := strings.Count(x.logs["a.test"].String(), `level=WARN msg="a post office that confirms`); n != 1 {
		t.Errorf("%d warnings about a confirmer that fails", n)
	}
	if got := x.offices["a.test"].directory.quiet; len(got) != 1 {
		t.Errorf("failures counted: %v", got)
	}
	x.peer("b.test", nil)
	x.ask("a.test")
	if got := x.offices["a.test"].directory.quiet; len(got) != 0 {
		t.Errorf("failures counted after it answered: %v", got)
	}
}

// A confirmation signed while a clock was wrong hides none that counts: not
// the office's own, which it signs again, nor one of another office, also
// if it was stored before.
func TestDirectoryConfirmedWithAWrongClock(t *testing.T) {
	x := newDirectoryWorld(t, []string{"a.test"}, []string{"b.test"})
	both := []string{"a.test", "b.test"}
	start := x.clk.Now()
	data := x.sign(listing{issued: start, offices: both, confirmers: both})
	x.give("a.test", data)
	x.give("b.test", data)
	// when each confirmer confirmed, after the start
	times := func(domain string) map[string]time.Duration {
		held, out := x.held(domain), map[string]time.Duration{}
		for _, c := range held.Confirmations {
			w, _ := held.Confirmer(c.Key)
			out[w.Domain] = time.Unix(int64(c.Time), 0).Sub(start).Round(time.Hour)
		}
		return out
	}

	// Both clocks run 200 days ahead for a while.
	x.clk.Advance(200 * day)
	x.look("a.test")
	x.look("b.test")
	x.ask("a.test")
	if got := times("a.test"); got["a.test"] != 200*day || got["b.test"] != 200*day {
		t.Fatalf("with the wrong clock: %v", got)
	}
	future := x.held("a.test").answer
	// With its clock right again a.test signs at once, keeps nothing of the
	// future, and takes none from b.test, which still hands one out.
	x.clk.Set(start.Add(time.Hour))
	for _, d := range both {
		// Limits go by time that passed, which on a real clock never runs
		// backwards.
		x.offices[d].directoryLimit = newNarrowLimiter(directoryPerHour, directoryBurst, directoryNetworks)
	}
	x.look("a.test")
	if got := times("a.test"); len(got) != 1 || got["a.test"] != time.Hour {
		t.Fatalf("with the clock right again: %v", got)
	}
	x.peer("b.test", serveData(future))
	before := x.held("a.test")
	x.ask("a.test")
	if x.held("a.test") != before || len(x.offices["a.test"].directory.quiet) != 0 {
		t.Fatalf("taken from a peer, or the peer was not heard: %v", times("a.test"))
	}
	x.look("b.test")
	x.peer("b.test", nil)
	x.ask("a.test")
	if got := times("a.test"); got["a.test"] != time.Hour || got["b.test"] != time.Hour {
		t.Fatalf("both clocks right: %v", got)
	}

	// What was stored with the wrong clock is judged by the right one.
	for _, d := range both {
		if err := x.offices[d].store.PutDirectory(context.Background(), future); err != nil {
			t.Fatal(err)
		}
		x.restart(d, nil)
		if got := times(d); len(got) != 1 || got[d] != time.Hour {
			t.Fatalf("%s after a restart: %v", d, got)
		}
	}
	x.ask("a.test")
	x.clk.Advance(29 * day)
	x.shows("confirmed again", x.app("a.test"), both...)

	// A peer may hand out one that counts beside one of the future.
	held, b := x.held("a.test"), x.offices["b.test"]
	var cs []dearpost.DirectoryConfirmation
	for _, at := range []time.Duration{0, 100 * day} {
		c, err := dearpost.ConfirmDirectory(held.Directory, b.key, x.clk.Now().Add(at))
		if err != nil {
			t.Fatal(err)
		}
		cs = append(cs, c)
	}
	x.peer("b.test", serveData(x.asAnswer(data, cs...)))
	x.ask("a.test")
	if got := times("a.test"); got["b.test"] != 29*day+time.Hour {
		t.Fatalf("the one that counts is hidden: %v", got)
	}
}

// The office confirms until the validity of the directory ends. It goes on
// answering with it until a new one takes its place.
func TestDirectoryEnds(t *testing.T) {
	x := newDirectoryWorld(t, []string{"a.test"})
	l := listing{issued: x.clk.Now(), valid: 20 * day, offices: []string{"gone.test"}, confirmers: []string{"a.test"}}
	x.give("a.test", x.sign(l))
	x.clk.Advance(19 * day)
	x.look("a.test")
	last := x.held("a.test")
	if got := last.Confirmations[0].Time; got != uint64(x.clk.Now().Unix()) {
		t.Fatalf("last confirmed at %v", unixTime(got))
	}
	x.clk.Advance(30 * day)
	x.look("a.test")
	if x.held("a.test") != last {
		t.Fatal("confirmed after its end")
	}
	x.restart("a.test", nil)
	if resp, data := x.get("a.test", http.MethodGet, nil); resp.StatusCode != http.StatusOK || !bytes.Equal(data, last.answer) {
		t.Fatalf("after its end and a restart: %d", resp.StatusCode)
	}
	if strings.Contains(x.logs["a.test"].String(), "cannot be confirmed") {
		t.Error("the end of its validity is logged as a failure to confirm")
	}
	l.issued = x.clk.Now()
	x.give("a.test", x.sign(l))
	if got := x.answer("a.test"); len(got.Confirmations) != 1 {
		t.Fatalf("the new one has %d confirmations", len(got.Confirmations))
	}
}

// An office the directory does not name as a confirmer serves it and
// follows the confirmers, but confirms nothing. One without directory keys
// holds none, whatever its file and its database have.
func TestDirectoryOfOthers(t *testing.T) {
	x := newDirectoryWorld(t, []string{"a.test"}, []string{"c.test"})
	l := listing{issued: x.clk.Now(), offices: []string{"c.test"}, confirmers: []string{"a.test"}}
	x.give("c.test", x.sign(l))
	if got := x.answer("c.test"); len(got.Confirmations) != 0 {
		t.Fatalf("%d confirmations of an office that is no confirmer", len(got.Confirmations))
	}
	x.clk.Advance(time.Minute)
	l.issued, l.offices = x.clk.Now(), []string{"gone.test"}
	x.give("a.test", x.sign(l))
	if !x.ask("c.test") {
		t.Fatal("c.test does not follow the confirmers")
	}
	if got := x.answer("c.test"); len(got.Confirmations) != 1 || got.Offices[0].Domains[0] != "gone.test" {
		t.Fatalf("c.test has %d confirmations", len(got.Confirmations))
	}

	x.restart("c.test", func(c *Config) { c.DirectoryKeys = nil })
	if resp, data := x.get("c.test", http.MethodGet, nil); resp.StatusCode != http.StatusNotFound || !bytes.Contains(data, []byte(dearpost.ErrCodeNotFound)) {
		t.Fatalf("without keys: %d %q", resp.StatusCode, data)
	}
	x.restart("c.test", func(c *Config) { c.DirectoryKeys = x.keys })
	if got := x.answer("c.test"); got.Offices[0].Domains[0] != "gone.test" {
		t.Fatal("with its keys again it went back to the list in the file")
	}
}

// What the operator puts into the file counts only if it is a directory
// that counts. A mistake there is logged once and stops nothing.
func TestDirectoryFile(t *testing.T) {
	x := newDirectoryWorld(t, []string{"a.test"})
	logs, l := x.logs["a.test"], listing{issued: x.clk.Now(), offices: []string{"gone.test"}, confirmers: []string{"a.test"}}
	refused := func() int { return strings.Count(logs.String(), "the directory file is refused") }
	if refused() != 1 || !strings.Contains(logs.String(), "no such file") {
		t.Fatalf("an office whose file is missing says:\n%s", logs)
	}
	good := x.sign(l)
	x.give("a.test", good[:len(good)/2])
	if x.offices["a.test"].directory.held.Load() != nil || refused() != 2 {
		t.Fatal("half a file counts, or nobody is told")
	}
	x.give("a.test", good)
	held := x.held("a.test")

	with := func(change func(*listing)) []byte { l := l; change(&l); return x.sign(l) }
	for i, c := range []struct {
		what, why string
		data      []byte
	}{
		{"garbage", "invalid directory", []byte("directory")},
		{"too large", "over", make([]byte, 20<<20)},
		{"one signature", "sign", with(func(l *listing) { l.issued, l.signers = l.issued.Add(time.Minute), []int{0} })},
		{"of the future", "future", with(func(l *listing) { l.issued = l.issued.Add(time.Hour) })},
		{"ended", "expired", with(func(l *listing) { l.issued, l.valid = l.issued.Add(-2*time.Hour), time.Hour })},
		{"another of the same second", "same second", with(func(l *listing) { l.operator = "Somebody" })},
	} {
		before := len(logs.String())
		x.give("a.test", c.data)
		x.look("a.test")
		x.look("a.test")
		if got := logs.String()[before:]; refused() != 3+i || !strings.Contains(got, c.why) {
			t.Errorf("%s: logged %q", c.what, got)
		}
		if x.held("a.test") != held {
			t.Fatalf("%s: changed what the office holds", c.what)
		}
	}
	x.restart("a.test", nil)
	if !bytes.Equal(x.held("a.test").answer, held.answer) {
		t.Fatal("a bad file at the start changed what the office holds")
	}

	// One of the future counts once its time has come.
	x.give("a.test", with(func(l *listing) { l.issued, l.operator = l.issued.Add(time.Hour), "Later" }))
	x.clk.Advance(2 * time.Hour)
	x.look("a.test")
	if got := x.held("a.test").Offices[0].Operator; got != "Later" {
		t.Fatalf("the list of %s", got)
	}

	// An answer of a post office is as good as the signed file, and its
	// confirmations count. One more signature makes no other directory.
	l.issued, l.confirmers = x.clk.Now(), []string{"a.test", "gone.test"}
	l.offices = []string{"gone.test"}
	signed := x.sign(l)
	d, err := dearpost.ParseDirectory(signed)
	if err != nil {
		t.Fatal(err)
	}
	c, err := dearpost.ConfirmDirectory(d, goneKey(), x.clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	x.give("a.test", x.asAnswer(signed, c))
	if got := x.answer("a.test"); len(got.Confirmations) != 2 {
		t.Fatalf("%d confirmations", len(got.Confirmations))
	}
	held = x.held("a.test")
	n := refused()
	x.give("a.test", with(func(l *listing) { l.signers = []int{0, 1, 2} }))
	if x.held("a.test") != held || refused() != n {
		t.Fatal("one more signature makes another directory")
	}
}

// A copy in the database that is damaged or signed by others costs the
// office that copy and nothing else.
func TestDirectoryKeptCopyIsBad(t *testing.T) {
	x := newDirectoryWorld(t, []string{"a.test"})
	l := listing{issued: x.clk.Now(), offices: []string{"gone.test"}, confirmers: []string{"a.test"}}
	x.give("a.test", x.sign(l))
	good := x.held("a.test")
	forger := *x
	forger.signers, _ = directorySigners(t)
	l.issued = l.issued.Add(time.Minute)
	damaged := bytes.Clone(good.answer)
	damaged[len(damaged)/3] ^= 1
	for what, kept := range map[string][]byte{"damaged": damaged, "cut": good.answer[:100], "empty": {}, "of other keys": x.asAnswer(forger.sign(l))} {
		put := func() {
			if err := x.offices["a.test"].store.PutDirectory(context.Background(), kept); err != nil {
				t.Fatal(err)
			}
		}
		put()
		x.restart("a.test", nil)
		if got := x.answer("a.test"); !bytes.Equal(got.Digest(), good.Digest()) || len(got.Confirmations) != 1 {
			t.Fatalf("%s: the office does not go on with the file", what)
		}
		put()
		x.restart("a.test", func(c *Config) { c.DirectoryFile = "" })
		if x.offices["a.test"].directory.held.Load() != nil {
			t.Fatalf("%s: it counts", what)
		}
		x.restart("a.test", func(c *Config) { c.DirectoryFile = x.files["a.test"] })
	}
	if n := strings.Count(x.logs["a.test"].String(), "kept in the database cannot be used"); n < 8 {
		t.Errorf("logged %d times", n)
	}

	// Without its table the office goes on from memory, and says so once.
	x.sql("a.test", `DROP TABLE directory`)
	x.clk.Advance(8 * day)
	x.look("a.test")
	x.look("a.test")
	if got := x.answer("a.test").Confirmations[0].Time; got != uint64(x.clk.Now().Unix()) {
		t.Fatal("not confirmed")
	}
	if n := strings.Count(x.logs["a.test"].String(), "cannot be stored"); n != 1 {
		t.Errorf("logged %d times", n)
	}
	// A table with other columns, at the start.
	x.sql("a.test", `CREATE TABLE directory (x)`)
	x.restart("a.test", nil)
	x.answer("a.test")
}

// Anyone may ask, and is told when nothing changed.
func TestDirectoryAnswer(t *testing.T) {
	x := newDirectoryWorld(t, []string{"a.test", "a2.test"})
	x.give("a.test", x.sign(listing{issued: x.clk.Now(), offices: []string{"gone.test"}, confirmers: []string{"a.test"}}))
	resp, data := x.get("a2.test", http.MethodGet, nil)
	tag := resp.Header.Get("ETag")
	check := func(what string, resp *http.Response) {
		t.Helper()
		if got := resp.Header.Get("ETag"); got != tag || len(got) != 66 || got[0] != '"' {
			t.Errorf("%s: ETag %s", what, got)
		}
		if got := resp.Header.Values("Cache-Control"); !slices.Equal(got, []string{"public, max-age=300"}) {
			t.Errorf("%s: Cache-Control %q", what, got)
		}
	}
	check("GET", resp)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/cbor" || resp.ContentLength != int64(len(data)) || !bytes.Equal(data, x.held("a.test").answer) {
		t.Fatalf("%d %v, %d bytes", resp.StatusCode, resp.Header, len(data))
	}
	resp, body := x.get("a.test", http.MethodHead, nil)
	check("HEAD", resp)
	if resp.StatusCode != http.StatusOK || resp.ContentLength != int64(len(data)) || len(body) != 0 {
		t.Fatalf("HEAD: %d, length %d", resp.StatusCode, resp.ContentLength)
	}
	for _, c := range []struct {
		match []string
		want  int
	}{
		{[]string{tag}, http.StatusNotModified},
		{[]string{"W/" + tag}, http.StatusNotModified},
		{[]string{`"other", ` + tag}, http.StatusNotModified},
		{[]string{`"other"`, tag}, http.StatusNotModified},
		{[]string{"*"}, http.StatusNotModified},
		{[]string{`"other"`}, http.StatusOK},
		{[]string{strings.Trim(tag, `"`)}, http.StatusOK},
		{[]string{""}, http.StatusOK},
	} {
		resp, body := x.get("a.test", http.MethodGet, http.Header{"If-None-Match": c.match})
		check(fmt.Sprint(c.match), resp)
		if resp.StatusCode != c.want || (len(body) == 0) != (c.want == http.StatusNotModified) {
			t.Errorf("If-None-Match %q: %d with %d bytes", c.match, resp.StatusCode, len(body))
		}
	}
	// A new confirmation makes another answer.
	x.clk.Advance(7 * day)
	x.look("a.test")
	if resp, _ := x.get("a.test", http.MethodGet, http.Header{"If-None-Match": {tag}}); resp.StatusCode != http.StatusOK || resp.Header.Get("ETag") == tag {
		t.Fatalf("after a week: %d", resp.StatusCode)
	}
	if resp, _ := x.get("a.test", http.MethodPost, nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", resp.StatusCode)
	}
}

// A thousand people behind one address may ask in the same minute. Whoever
// asks without end is told to wait, and nobody else is.
func TestDirectoryRequestsPerNetwork(t *testing.T) {
	x := newDirectoryWorld(t, []string{"a.test"})
	x.give("a.test", x.sign(listing{issued: x.clk.Now(), offices: []string{"gone.test"}, confirmers: []string{"a.test"}}))
	x.restart("a.test", func(c *Config) { c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")} })
	from := func(ip string) int {
		resp, _ := x.get("a.test", http.MethodHead, http.Header{"X-Forwarded-For": {ip}})
		if resp.StatusCode == http.StatusTooManyRequests && resp.Header.Get("Retry-After") == "" {
			t.Fatal("a refusal that names no time")
		}
		return resp.StatusCode
	}
	for i := range directoryBurst {
		if got := from("192.0.2.1"); got != http.StatusOK {
			t.Fatalf("request %d: %d", i, got)
		}
	}
	if got := from("192.0.2.1"); got != http.StatusTooManyRequests {
		t.Fatalf("one more: %d", got)
	}
	if got := from("192.0.2.2"); got != http.StatusOK {
		t.Fatalf("another address: %d", got)
	}
	x.clk.Advance(time.Minute)
	if got := from("192.0.2.1"); got != http.StatusOK {
		t.Fatalf("a minute later: %d", got)
	}
	if n := x.offices["a.test"].metrics.limits["directory"]; n != 1 {
		t.Errorf("%d refusals counted", n)
	}
}

// Run looks at the file and asks the others by itself while apps ask, and
// ends with the office.
func TestDirectoryRuns(t *testing.T) {
	defer func(l, a, s time.Duration) { directoryLookEvery, directoryAskEvery, directoryAskSoon = l, a, s }(directoryLookEvery, directoryAskEvery, directoryAskSoon)
	directoryLookEvery, directoryAskEvery, directoryAskSoon = 20*time.Millisecond, 50*time.Millisecond, 20*time.Millisecond
	x := newDirectoryWorld(t, []string{"a.test"}, []string{"b.test"})
	both := []string{"a.test", "b.test"}
	first := x.sign(listing{issued: x.clk.Now().Add(-time.Hour), offices: both, confirmers: both})
	x.give("a.test", first)
	x.give("b.test", first)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for _, d := range both {
		wg.Go(func() { x.offices[d].Run(ctx) })
		wg.Go(func() {
			for ctx.Err() == nil {
				x.get(d, http.MethodHead, nil)
				time.Sleep(time.Millisecond)
			}
		})
	}
	reaches := func(offices int) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			a, b := x.held("a.test"), x.held("b.test")
			if len(a.Offices) == offices && len(b.Offices) == offices && len(a.Confirmations) == 2 && len(b.Confirmations) == 2 {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("a.test: %d offices, %d confirmations; b.test: %d, %d", len(a.Offices), len(a.Confirmations), len(b.Offices), len(b.Confirmations))
			}
		}
	}
	reaches(2)
	if err := writeFileAtomic(x.files["a.test"], x.sign(listing{issued: x.clk.Now(), offices: both[1:], confirmers: both}), 0o600); err != nil {
		t.Fatal(err)
	}
	reaches(1)
	cancel()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the office does not stop")
	}
}
