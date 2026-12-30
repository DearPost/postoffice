package regdomain

import "testing"

func TestOf(t *testing.T) {
	for _, c := range []struct{ domain, group, name string }{
		{"example.org", "example.org", ""},
		{"mail.example.org", "example.org", ""},
		{"a.b.example.co.uk", "example.co.uk", ""},
		{"m1.a.test", "a.test", ""},
		{"home.duckdns.org", "duckdns.org", "home.duckdns.org"},
		{"mail.home.duckdns.org", "duckdns.org", "home.duckdns.org"},
		{"someone.github.io", "github.io", "someone.github.io"},
		{"duckdns.org", "duckdns.org", ""},
		{"org", "org", ""},
	} {
		if g, n := Of(c.domain); g != c.group || n != c.name {
			t.Errorf("Of(%s) = %q, %q, want %q, %q", c.domain, g, n, c.group, c.name)
		}
	}
}

// However many names take all they may, one after the other, they never
// pass the limit together and leave a quiet one a part.
func TestNameLimitLeavesRoom(t *testing.T) {
	const limit = 1000.0
	if got := NameLimit(limit, 0, 1); got != limit/NamePart {
		t.Errorf("a name alone gets %v", got)
	}
	if got := NameLimit(limit, 0, 600); got != 600 {
		t.Errorf("a name alone gets %v, less than the largest request", got)
	}
	if got := NameLimit(limit, limit+5, 1); got != 0 {
		t.Errorf("a name gets %v of a full limit", got)
	}
	for _, n := range []int{1, 4, 30, 200} {
		used := 0.0
		for range n {
			used += NameLimit(limit, used, 1)
		}
		if want := 0.85 * 4 / float64(n+4); used > limit || (limit-used)/limit < want {
			t.Errorf("%d greedy names use %.0f of %.0f, leaving less than %.3f of it", n, used, limit, want)
		}
	}
}
