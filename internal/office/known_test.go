package office

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"

	"github.com/DearPost/postoffice/internal/store"
)

// knownChecked counts the devices found in memory that were compared with
// the database.
var knownChecked atomic.Int64

// Every test of this package is a test of the devices in memory
// (store.KnownDevice): whenever one is found there, it must say what the
// database says at that moment. That catches a change that did not take it
// out of memory, and a handler that changed what it shares with others.
func init() {
	if os.Getenv(loadServerEnv) != "" {
		return
	}
	checkKnown = func(o *Office, id []byte, d store.KnownDevice) {
		mark := o.store.KnownMark()
		cur, err := o.storedDevice(context.Background(), id)
		if err == nil && reflect.DeepEqual(d, *cur.stored) {
			knownChecked.Add(1)
			return
		}
		// It may have changed since it was found: then it left memory, or
		// is leaving it.
		if _, ok := o.store.KnownDevice(id); !ok || o.store.KnownMark() != mark {
			return
		}
		go panic(fmt.Sprintf("device %x in memory: %+v, the database says %+v, %v", id, d, cur, err)) // not for logPanics
	}
}

// inboxAs asks for the inbox, signed with key as the device of c.
func inboxAs(c *client.Client, key *dearpost.SigningKey) (status int, err error) {
	req, err := http.NewRequest(http.MethodGet, c.Base+"/v0/inbox", nil)
	if err != nil {
		return 0, err
	}
	if err := dearpost.SignRequest(req, nil, dearpost.HeaderDevice, dearpost.B64(c.Device.ID), key, c.Now()); err != nil {
		return 0, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, nil
}

// A device that is revoked while it sends requests is refused from the
// answer to the revocation on.
func TestRevokedDeviceRefusedAtOnce(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	base := w.offices["a.test"].base
	before := knownChecked.Load()
	for round := range 8 {
		addr := fmt.Sprintf("alice%d@a.test", round)
		phone := w.user(addr)
		tablet := deviceClient(t, w, base, addr, phone.Device.Identity, w.clk.Now())
		update := func(version uint64, revoked ...[]byte) {
			t.Helper()
			next, err := dearpost.NewRecord(phone.Device.Identity, addr, version, []dearpost.DeviceCertificate{phone.Device.Cert, tablet.Device.Cert}, revoked)
			if err != nil {
				t.Fatal(err)
			}
			if err := phone.UpdateRecord(ctx, next); err != nil {
				t.Fatal(err)
			}
		}
		update(2)
		var revoked atomic.Bool
		var served atomic.Int64
		stop := make(chan struct{})
		stopped := sync.OnceFunc(func() { close(stop) })
		var wg sync.WaitGroup
		defer wg.Wait()
		defer stopped()
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					late := revoked.Load()
					status, err := inboxAs(tablet, tablet.Device.Key)
					if err != nil || late && status != http.StatusUnauthorized {
						t.Errorf("a revoked device got %d, %v", status, err)
						return
					}
					if status == http.StatusOK {
						served.Add(1)
					}
				}
			}()
		}
		eventually(t, "requests of the tablet", func() bool { return served.Load() >= 20 })
		update(3, tablet.Device.ID)
		revoked.Store(true)
		time.Sleep(20 * time.Millisecond)
		stopped()
		wg.Wait()
	}
	if knownChecked.Load() == before {
		t.Fatal("no device was found in memory")
	}
}

// A request that does not prove itself is answered the same, and after the
// same reads of the database, whether the device it names is in memory or
// not: that it is there shows that it was here lately.
func TestUnprovenRequestReadsTheDevice(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	alice := w.user("alice@a.test")
	o := w.offices["a.test"]
	key, err := dearpost.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	inMemory := func() bool { _, ok := o.store.KnownDevice(alice.Device.ID); return ok }
	db, err := sql.Open("sqlite", "file:"+filepath.Join(o.cfg.DataDir, "postoffice.db")+"?_pragma=busy_timeout(10000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// The same requests against a table that can be read, and one that
	// cannot: a request that reads it fails.
	ask := func(proven, readable bool) int {
		t.Helper()
		if !readable {
			if _, err := db.Exec(`ALTER TABLE addresses RENAME TO away`); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if _, err := db.Exec(`ALTER TABLE away RENAME TO addresses`); err != nil {
					t.Fatal(err)
				}
			}()
		}
		k := key
		if proven {
			k = alice.Device.Key
		}
		status, err := inboxAs(alice, k)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	saved := checkKnown
	checkKnown = nil // it reads as well
	defer func() { checkKnown = saved }()

	if inMemory() {
		t.Fatal("in memory before its first request")
	}
	if got := ask(false, true); got != http.StatusUnauthorized || inMemory() {
		t.Fatalf("cold, unproven: %d, in memory %v", got, inMemory())
	}
	if got := ask(false, false); got != http.StatusInternalServerError {
		t.Fatalf("cold, unproven, unreadable: %d", got)
	}
	if got := ask(true, true); got != http.StatusOK || !inMemory() {
		t.Fatalf("proven: %d, in memory %v", got, inMemory())
	}
	if got := ask(false, true); got != http.StatusUnauthorized {
		t.Fatalf("warm, unproven: %d", got)
	}
	if got := ask(false, false); got != http.StatusInternalServerError {
		t.Fatalf("warm, unproven, unreadable: %d: it did not read the device", got)
	}
	if got := ask(true, false); got != http.StatusOK {
		t.Fatalf("warm, proven: %d: it read the record", got)
	}
}

// What a device in memory may do changes with the time, not only with a
// commit: a device waits until its active_from, and those of a rebind
// change places when the hold ends.
func TestDeviceInMemoryJudgedAtTheRequest(t *testing.T) {
	w := newWorld(t, 64<<20, "a.test")
	ctx := context.Background()
	const addr = "alice@a.test"
	o := w.offices["a.test"]
	phone := w.user(addr)
	identity := phone.Device.Identity
	laptop := deviceClient(t, w, o.base, addr, identity, w.clk.Now().Add(24*time.Hour))
	next, err := dearpost.NewRecord(identity, addr, 2, []dearpost.DeviceCertificate{phone.Device.Cert, laptop.Device.Cert}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := phone.UpdateRecord(ctx, next); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, _, err := laptop.Settings(ctx); !client.IsCode(err, dearpost.ErrCodeDeviceWaiting) {
			t.Fatalf("a waiting device: %v", err)
		}
	}
	w.clk.Advance(24 * time.Hour)
	if _, _, err := laptop.Settings(ctx); err != nil {
		t.Fatalf("a device whose time has come: %v", err)
	}
}
