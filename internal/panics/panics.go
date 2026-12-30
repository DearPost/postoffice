// Package panics says what a recovered panic was, for a log that must not
// carry anything about people.
package panics

import (
	"fmt"
	"runtime"
)

// Kind describes the recovered value v without its content, which may quote
// what the code worked on: an address, a line of a message. An error of the
// Go runtime is told in full, since it names only indexes and types; of
// anything else only the type is.
func Kind(v any) string {
	if err, ok := v.(runtime.Error); ok {
		return err.Error()
	}
	return fmt.Sprintf("%T", v)
}
