package office

import (
	"reflect"

	"github.com/DearPost/protocol/go/dearpost"
)

// What another post office answers goes to the apps byte for byte, because
// signatures and proofs cover it. The apps check it themselves, but every
// version of them that people have is in the way of whatever that post
// office makes up. So an answer that breaks the rules stops here, as
// office-down, like any other broken answer (PROTOCOL.md, section 10.3).

const (
	// maxPassedNumber is the largest number passed on in a field this
	// version knows: times in seconds, versions of a record, epochs and
	// sizes stay far below it, and languages that count in signed 64-bit
	// integers or in floating point can still add to it.
	maxPassedNumber = 1<<53 - 1

	// maxPlainRefusal is the most bytes of a refusal without a record and
	// a proof: a code, a message, a pointer of 4 KiB, and room for fields
	// of later versions.
	maxPlainRefusal = 8 << 10
)

// passableRefusal reports whether e, a refusal of another post office of
// size bytes, may go to a device that asked about address, "" for a request
// about none. What only some refusals carry (section 9.2) is refused in
// any other, and is checked as far as this post office can: the record and
// the pointer whole, the proof for its numbers alone.
func passableRefusal(e *dearpost.ErrorResponse, size int, address string) bool {
	if !numbersPass(e) {
		return false
	}
	if e.Error == dearpost.ErrCodeAddressMoved {
		_, err := e.CheckMoved(address, nil)
		return err == nil && e.KTProof != nil
	}
	// The record of a closed address goes only to the person's own
	// requests, which never come this way. Its pointer is checked with the
	// key the app knows.
	return e.Record == nil &&
		(e.Move == nil || e.Error == dearpost.ErrCodeAddressClosed && e.Move.Address == address) &&
		(e.KTProof != nil && e.Error == dearpost.ErrCodeNoSuchAddress || e.KTProof == nil && size <= maxPlainRefusal)
}

// numbersPass reports whether every number in v, an answer that was
// decoded, may be passed on.
func numbersPass(v any) bool { return numbersFit(reflect.ValueOf(v)) }

func numbersFit(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Uint64:
		return v.Uint() <= maxPassedNumber
	case reflect.Pointer:
		return v.IsNil() || numbersFit(v.Elem())
	case reflect.Slice:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return true
		}
		for i := range v.Len() {
			if !numbersFit(v.Index(i)) {
				return false
			}
		}
	case reflect.Struct:
		for i := range v.NumField() {
			// What is not exported is the object as it was received.
			if v.Type().Field(i).IsExported() && !numbersFit(v.Field(i)) {
				return false
			}
		}
	}
	return true
}
