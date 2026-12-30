package panics

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestKind(t *testing.T) {
	const content = "anna@a.test: dear friend"
	recovered := func(f func()) (kind string) {
		defer func() { kind = Kind(recover()) }()
		f()
		return ""
	}
	var none map[string]int
	letters := []string{content}
	three := 3
	var any any = content
	for _, c := range []struct {
		name string
		f    func()
		want string
	}{
		{"a text", func() { panic(content) }, "string"},
		{"an error", func() { panic(errors.New(content)) }, "*errors.errorString"},
		{"a wrapped error", func() { panic(fmt.Errorf("read %s: %w", content, errors.ErrUnsupported)) }, "*fmt.wrapError"},
		{"a value", func() { panic(struct{ Address string }{content}) }, "struct { Address string }"},
		{"an index", func() { _ = letters[three] }, "runtime error: index out of range [3] with length 1"},
		{"a nil map", func() { none[content]++ }, "assignment to entry in nil map"},
		{"a wrong type", func() { _ = any.(int) }, "interface conversion: interface {} is string, not int"},
	} {
		got := recovered(c.f)
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if strings.Contains(got, "anna") {
			t.Errorf("%s: %q quotes the content", c.name, got)
		}
	}
}
