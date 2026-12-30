package store

import (
	"testing"
	"time"
)

// The time the writer is held adds up, whoever held it, and waiting for it
// does not count.
func TestWriterBusy(t *testing.T) {
	var l writerLock
	start := time.Now()
	l.Lock()
	done := make(chan struct{})
	go func() { l.Lock(); l.Unlock(); close(done) }()
	time.Sleep(30 * time.Millisecond)
	l.Unlock()
	<-done
	if d := time.Duration(l.busy.Load()); d < 30*time.Millisecond || d > time.Since(start) {
		t.Errorf("busy for %v", d)
	}
}
