package office

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// deliveryGate holds every delivery an office gets in its tap until want
// deliveries wait at once, or for hold, and counts the most that waited
// at once, per office and in all.
type deliveryGate struct {
	mu      sync.Mutex
	want    int
	hold    time.Duration
	at      map[string]int
	most    map[string]int
	all     int
	mostAll int
	full    chan struct{} // closed once want waited at once
	opened  bool
}

func newDeliveryGate(want int, hold time.Duration) *deliveryGate {
	return &deliveryGate{want: want, hold: hold, at: map[string]int{}, most: map[string]int{}, full: make(chan struct{})}
}

func (g *deliveryGate) tap(office string, r *http.Request, _ []byte) {
	if r.URL.Path != "/v0/federation/envelopes" {
		return
	}
	g.mu.Lock()
	g.at[office]++
	g.all++
	g.most[office] = max(g.most[office], g.at[office])
	g.mostAll = max(g.mostAll, g.all)
	if g.all >= g.want && !g.opened {
		g.opened = true
		close(g.full)
	}
	g.mu.Unlock()
	t := time.NewTimer(g.hold)
	select {
	case <-g.full:
	case <-t.C:
	}
	t.Stop()
	g.mu.Lock()
	g.at[office]--
	g.all--
	g.mu.Unlock()
}

// lettersAtOnce sends one letter from sender to each of to, all at once,
// and returns the answers: the status and the Retry-After of each.
func lettersAtOnce(t *testing.T, sender *client.Client, to []string) []string {
	t.Helper()
	envs := make([]dearpost.Envelope, len(to))
	for i, a := range to {
		envs[i] = sealFor(t, sender, a, "Dear friend")
	}
	answers := make([]string, len(envs))
	var wg sync.WaitGroup
	for i, env := range envs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := sender.Post(context.Background(), env)
			var ae *client.APIError
			switch {
			case err == nil:
				answers[i] = "202"
			case errors.As(err, &ae):
				answers[i] = fmt.Sprintf("%d %s after %s", ae.Status, ae.Code, ae.RetryAfter)
			default:
				answers[i] = err.Error()
			}
		}()
	}
	wg.Wait()
	return answers
}

// One post office counts a writer's requests across all the domains it
// serves. The writer's post office counted them per registrable domain, so
// it sent 3 at once for each domain: a burst of letters to people who
// exist, across two or three domains of one post office, now and then got
// 429 there with a wait of hours. Now the domains of one post office share
// one turn: it never gets more than 3 of a person's requests at once, and
// every letter is taken.
func TestOneBudgetForAllDomainsOfAPostOffice(t *testing.T) {
	for round := range 50 {
		domains := []string{"b.test", "c.test"}
		if round%2 == 1 {
			domains = append(domains, "d.test")
		}
		t.Run(fmt.Sprintf("%d domains, round %d", len(domains), round), func(t *testing.T) {
			w := newWorldGroups(t, 1<<30, []string{"a.test"}, domains)
			s := w.user("sender@a.test")
			var to []string
			// As many as one sender may upload at once, more than the
			// post office's turn.
			for i := range uploadsPerSender {
				a := "friend" + strconv.Itoa(i) + "@" + domains[i%len(domains)]
				w.user(a)
				to = append(to, a)
			}
			g := newDeliveryGate(writerMissesBurst+1, 100*time.Millisecond)
			w.setTap(g.tap)
			answers := lettersAtOnce(t, s, to)
			w.setTap(nil)
			for i, a := range answers {
				if a != "202" {
					t.Errorf("letter to %s, sent with %d others at once: %s", to[i], len(to)-1, a)
				}
			}
			if g.mostAll > writerMissesBurst {
				t.Errorf("the post office of %v got %d of one person's letters at once, want at most %d", domains, g.mostAll, writerMissesBurst)
			}
		})
	}
}

// A post office may serve its domains from several hosts: discovery finds
// them at different hosts and ports, with the same domain key. They are
// one post office too.
func TestOneBudgetForDomainsWithOneKey(t *testing.T) {
	for round := range 10 {
		t.Run(fmt.Sprintf("round %d", round), func(t *testing.T) {
			w := newWorldEndpoints(t, 1<<30, [][]string{{"a.test"}}, [][]string{{"b.test"}, {"c.test"}})
			if w.offices["b.test"].base == w.offices["c.test"].base {
				t.Fatal("b.test and c.test at one endpoint")
			}
			s := w.user("sender@a.test")
			var to []string
			// As many as one sender may upload at once, more than the
			// post office's turn.
			for i := range uploadsPerSender {
				a := "friend" + strconv.Itoa(i) + "@" + []string{"b.test", "c.test"}[i%2]
				w.user(a)
				to = append(to, a)
			}
			g := newDeliveryGate(writerMissesBurst+1, 100*time.Millisecond)
			w.setTap(g.tap)
			answers := lettersAtOnce(t, s, to)
			w.setTap(nil)
			for i, a := range answers {
				if a != "202" {
					t.Errorf("letter to %s, sent with %d others at once: %s", to[i], len(to)-1, a)
				}
			}
			if g.mostAll > writerMissesBurst {
				t.Errorf("the post office got %d of one person's letters at once, want at most %d", g.mostAll, writerMissesBurst)
			}
		})
	}
}

// Two post offices are still two budgets: letters to people at both go
// to both at once, and misses at one leave the other open.
func TestTwoPostOfficesTwoBudgets(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t, 1<<30, "a.test", "b.test", "c.test")
	s := w.user("sender@a.test")
	var to []string
	for i := range uploadsPerSender { // as many as one sender may upload at once
		a := "friend" + strconv.Itoa(i) + "@" + []string{"b.test", "c.test"}[i%2]
		w.user(a)
		to = append(to, a)
	}
	// Each delivery waits until all of them arrived: at most 10 seconds.
	g := newDeliveryGate(len(to), 10*time.Second)
	w.setTap(g.tap)
	answers := lettersAtOnce(t, s, to)
	w.setTap(nil)
	for i, a := range answers {
		if a != "202" {
			t.Errorf("letter to %s: %s", to[i], a)
		}
	}
	if g.mostAll != len(to) || g.most["b.test"] != len(to)/2 || g.most["c.test"] != len(to)/2 {
		t.Errorf("at once: %d in all, %d at b.test, %d at c.test; want %d, %d each", g.mostAll, g.most["b.test"], g.most["c.test"], len(to), len(to)/2)
	}
	for i := range writerMissesBurst {
		if _, err := s.Lookup(ctx, "typo"+strconv.Itoa(i)+"@b.test"); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
			t.Fatalf("typo %d: %v", i, err)
		}
	}
	if _, err := s.Lookup(ctx, "friend0@b.test"); !isCode(err, dearpost.ErrCodeRateLimited) {
		t.Errorf("after %d misses at b.test, a lookup there: %v, want rate-limited", writerMissesBurst, err)
	}
	if _, err := s.Lookup(ctx, "friend1@c.test"); err != nil {
		t.Errorf("after misses at b.test, a lookup at c.test: %v", err)
	}
}

// Misses at one domain of a post office count for all its domains, as
// that post office counts them: with none left, a request to another of
// its domains is answered here at once, and that post office never sees
// it, rather than answering 429 there. It only serves the descriptor of
// c.test, the first time this post office looks for it.
func TestMissesCountForAllDomainsOfAPostOffice(t *testing.T) {
	ctx := context.Background()
	w := newWorldGroups(t, 1<<30, []string{"a.test"}, []string{"b.test", "c.test"})
	s := w.user("sender@a.test")
	w.user("friend@c.test")
	for i := range writerMissesBurst {
		if _, err := s.Lookup(ctx, "typo"+strconv.Itoa(i)+"@b.test"); !isCode(err, dearpost.ErrCodeNoSuchAddress) {
			t.Fatalf("typo %d: %v", i, err)
		}
	}
	var mu sync.Mutex
	asked := 0
	w.setTap(func(office string, r *http.Request, _ []byte) {
		if office == "b.test" && strings.HasPrefix(r.URL.Path, "/v0/federation/") {
			mu.Lock()
			asked++
			mu.Unlock()
		}
	})
	_, err := s.Lookup(ctx, "friend@c.test")
	w.setTap(nil)
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeRateLimited || ae.RetryAfter < time.Minute {
		t.Fatalf("after %d misses at b.test, a lookup at c.test of the same post office: %v, want rate-limited for a while", writerMissesBurst, err)
	}
	if asked != 0 {
		t.Errorf("the post office of b.test and c.test got %d federation requests, want none", asked)
	}
}

// Names of other post offices: one host and port, or one domain key, is
// one post office; the registrable domain stands in when discovery fails.
func TestOfficeNames(t *testing.T) {
	now := time.Now()
	key := func(b byte) dearpost.HybridPublicKey {
		return dearpost.HybridPublicKey{Ed25519: []byte{b}, MLDSA65: []byte{b}}
	}
	n := newOfficeNames()
	first := n.name("post.b.test:443", key(1), now)
	if got := n.name("post.b.test:443", key(2), now); got != first {
		t.Errorf("same host and port, another key: %q, want %q", got, first)
	}
	if got := n.name("c.test:443", key(1), now); got != first {
		t.Errorf("same key at another host: %q, want %q", got, first)
	}
	if got := n.name("c.test:443", key(3), now); got != first {
		t.Errorf("a host already named, another key: %q, want %q", got, first)
	}
	if got := n.name("d.test:443", key(4), now); got == first {
		t.Errorf("another host and key: %q, the same name", got)
	}

	for u, want := range map[string]string{
		"https://Post.Example.org/.well-known/dearpost?domain=x": "post.example.org:443",
		"https://post.example.org:8443/.well-known/dearpost":     "post.example.org:8443",
		"http://127.0.0.1:8080":                                  "127.0.0.1:8080",
		"http://127.0.0.1":                                       "127.0.0.1:80",
		"https://[::1]/x":                                        "[::1]:443",
	} {
		if got, err := endpointOf(u); err != nil || got != want {
			t.Errorf("endpoint of %s: %q %v, want %q", u, got, err, want)
		}
	}

	// A domain whose discovery fails counts as its registrable domain.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := "http://" + l.Addr().String()
	l.Close()
	res := &Resolver{Client: &http.Client{Timeout: 5 * time.Second}, Overrides: map[string]string{"mail.gone.test": gone}, CacheFor: time.Hour, Now: time.Now}
	o := &Office{
		cfg:          Config{Now: time.Now},
		resolver:     res,
		fed:          &fedClient{resolver: res, gate: newOutGate(outGlobal, outPerDomain), mem: newBudget(1 << 20)},
		otherOffices: newOfficeNames(),
	}
	if got := o.findOffice(context.Background(), "mail.gone.test"); got != "domain gone.test" {
		t.Errorf("a domain without a post office: %q", got)
	}
	if _, ok := o.cachedOffice("mail.gone.test"); ok {
		t.Error("a failed discovery was kept")
	}
}

// The names are bounded on insert: unused ones go first, then any.
func TestOfficeNamesBounded(t *testing.T) {
	now := time.Now()
	m := map[string]officeName{}
	for i := range maxOfficeNames {
		put(m, strconv.Itoa(i), officeName{name: "old", seen: now.Add(-officeNameMemory - time.Minute)}, now)
	}
	put(m, "used", officeName{name: "new", seen: now}, now)
	if len(m) != 1 || m["used"].name != "new" {
		t.Fatalf("after names unused for %s: %d left", officeNameMemory, len(m))
	}
	for i := range maxOfficeNames + 1000 {
		put(m, strconv.Itoa(i), officeName{name: "recent", seen: now}, now)
		if len(m) > maxOfficeNames {
			t.Fatalf("%d names after %d inserts, bound %d", len(m), i+1, maxOfficeNames)
		}
	}
}
