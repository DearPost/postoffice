package office

import (
	"strconv"
	"testing"
	"time"
)

// Keys that anyone can make, such as the networks that write to the mail
// server, do not take all the memory, and a flood of them frees nobody who
// is at the limit: the buckets that are full, or will be soonest, go first.
func TestLimiterIsBounded(t *testing.T) {
	l := newLimiter(30, 20)
	now := time.Now()
	l.allow("idle", now)
	now = now.Add(time.Hour) // full again, but no cleanup yet
	for range 21 {
		l.allow("empty", now)
	}
	for range 40 {
		l.charge("owes", now)
	}
	now = now.Add(time.Minute) // both are the oldest from here on
	for i := range 3 * maxTrackedKeys {
		now = now.Add(time.Millisecond)
		if ok, _ := l.allow("new"+strconv.Itoa(i), now); !ok {
			t.Fatal("a new key was refused")
		}
		if n := l.size(); n > maxTrackedKeys {
			t.Fatalf("%d keys, want %d at most", n, maxTrackedKeys)
		}
	}
	if l.has("idle") {
		t.Error("a full bucket was kept")
	}
	for _, key := range []string{"empty", "owes"} {
		if !l.has(key) {
			t.Errorf("%s: a flood of new keys freed it", key)
		}
	}
	// "empty" got back what 11 minutes bring, 5 of its 20, and no more.
	if n := l.tokens("empty", now); n > 6 {
		t.Errorf("a key at its limit has %.1f tokens again", n)
	}
}

// BenchmarkLimiterEviction is what a limiter with all its keys taken costs
// under its lock, once for every tenth of them.
func BenchmarkLimiterEviction(b *testing.B) {
	now := time.Now()
	for range b.N {
		b.StopTimer()
		l := newLimiter(30, 20)
		for i := range maxTrackedKeys {
			l.allow("network"+strconv.Itoa(i), now.Add(time.Duration(i)*time.Millisecond))
		}
		b.StartTimer()
		l.allow("one more", now)
	}
}
