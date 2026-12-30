package office

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/DearPost/protocol/go/dearpost"

	"github.com/DearPost/postoffice/internal/store"
)

// maxRecordHistory is how much the replaced versions of one person's
// records may take, and so the most a history answer carries of them. Apps
// take the history in one answer of at most 33 MiB. The largest record
// (dearpost.MaxRecordCertificates and the other maxima) takes 0.69 MB and
// may be followed by 36 versions that only confirm or revoke its devices,
// 24.8 MB, so the largest leaves room for them too.
const maxRecordHistory = 24 << 20

// historiesPerDevice is how many histories go out to one device at once. A
// device asks for one at a time; the second covers a connection that broke
// without the office noticing.
const historiesPerDevice = 2

// historyToken is how much of a history costs a device one more of its
// requests, so that asking for the largest again and again is not the same
// as the daily check, which carries no version at all.
const historyToken = 4 << 20

// ktHistory is an answer to GET /v0/kt/history before its records are read:
// they are immutable, and go out one after another (writeHistory).
type ktHistory struct {
	answer   dearpost.KTHistoryResponse // with no version in it
	address  string
	versions []store.KTVersion
	sizes    []int64 // of the records of versions
}

// historyOf builds the versions part of a history answer: the longest run
// of versions ending at the record whose leaf data and records are kept.
func historyOf(d store.KTProofData, since, l, r uint64) (ktHistory, error) {
	h := ktHistory{answer: dearpost.KTHistoryResponse{Versions: []dearpost.KTVersion{}}}
	start := len(d.Versions)
	for i := len(d.Versions) - 1; i >= 0; i-- {
		v := d.Versions[i]
		if v.Version <= since || d.Sizes[i] == 0 || v.Version != r-uint64(len(d.Versions)-1-i) {
			break
		}
		start = i
	}
	h.versions, h.sizes = d.Versions[start:], d.Sizes[start:]
	if len(h.versions) > 0 {
		h.answer.From = h.versions[0].Version - 1
		h.answer.Base = h.versions[0].Prev
		return h, nil
	}
	h.answer.From = r
	switch {
	case r == l && d.Leaf != nil:
		base := d.Leaf.History()
		h.answer.Base = base[:]
	case len(d.Versions) > 0 && d.Versions[len(d.Versions)-1].Version == r:
		base := d.Versions[len(d.Versions)-1].Leaf().History()
		h.answer.Base = base[:]
	default:
		return h, errors.New("kt: no history for the current version")
	}
	return h, nil
}

// largest returns the size of the largest record of the answer.
func (h ktHistory) largest() int64 {
	var n int64
	for _, s := range h.sizes {
		n = max(n, s)
	}
	return n
}

// parts returns the encoding of the answer around its records: what comes
// before the first version, and what comes before the record of each. In
// deterministic CBOR "versions" is the last field of the answer and
// "record" the last of a version, so each part is the encoding with that
// field empty, less the one byte that says so.
func (h ktHistory) parts() (head []byte, before [][]byte, size int64, err error) {
	if head, err = dearpost.Marshal(h.answer); err != nil {
		return nil, nil, 0, err
	}
	// The head of an array is that of the number, with another type.
	n := dearpost.MustMarshal(uint64(len(h.versions)))
	n[0] |= 0x80
	head = append(head[:len(head)-1], n...)
	size = int64(len(head))
	for i, v := range h.versions {
		b := dearpost.MustMarshal(struct {
			Epoch  uint64 `cbor:"epoch"`
			Record []byte `cbor:"record"`
		}{v.Epoch, []byte{}})
		before = append(before, b[:len(b)-1])
		size += int64(len(b)-1) + h.sizes[i]
	}
	return head, before, size, nil
}

// writeHistory writes the answer: head, and each record after its part. It
// holds one record at a time, whatever the number of versions. A record
// that was pruned since the answer began is an error: the answer cannot be
// completed any more.
func (e *ktEngine) writeHistory(ctx context.Context, w io.Writer, h ktHistory, head []byte, before [][]byte) error {
	if _, err := w.Write(head); err != nil {
		return err
	}
	for i, v := range h.versions {
		rec, err := e.o.store.RecordAt(ctx, h.address, v.Version)
		if err != nil {
			return err
		}
		if int64(len(rec)) != h.sizes[i] {
			return fmt.Errorf("kt: version %d has %d bytes, not %d", v.Version, len(rec), h.sizes[i])
		}
		for _, b := range [][]byte{before[i], rec} {
			if _, err := w.Write(b); err != nil {
				return err
			}
		}
	}
	return nil
}
