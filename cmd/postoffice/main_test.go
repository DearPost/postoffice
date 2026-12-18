package main

import (
	"slices"
	"testing"
)

func TestPushGatewaysKeepsDeprecatedFlag(t *testing.T) {
	for _, c := range []struct {
		list, old string
		want      []string
		warn      bool
	}{
		{"https://a.test", "", []string{"https://a.test"}, false},
		{"", "https://old.test", []string{"https://old.test"}, true},
		{"https://a.test, https://b.test", "https://a.test", []string{"https://a.test", "https://b.test"}, true},
		{"", "", nil, false},
	} {
		got, warn := pushGateways(c.list, c.old)
		if !slices.Equal(got, c.want) || warn != c.warn {
			t.Errorf("%q %q: %v %v", c.list, c.old, got, warn)
		}
	}
}
