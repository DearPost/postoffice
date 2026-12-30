package office

import (
	"slices"
	"testing"
)

func TestLimitRefusalsAreCountedByName(t *testing.T) {
	var m metrics
	if got := m.limitLines(); len(got) != 0 {
		t.Fatalf("lines before any refusal: %q", got)
	}
	m.hitLimit("blocks")
	m.hitLimit("blocks")
	m.hitLimit("address-record")
	want := []string{
		`dearpost_limit_refused_total{limit="address-record"} 1`,
		`dearpost_limit_refused_total{limit="blocks"} 2`,
	}
	if got := m.limitLines(); !slices.Equal(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
}
