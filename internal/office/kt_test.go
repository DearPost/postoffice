package office

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

// ktSpec describes one office of a key transparency test world.
type ktSpec struct {
	name       string            // key in the world; the domain unless it is a twin
	domain     string            // served domain
	keysFrom   string            // copy domain.key and vrf.key from this office: an evil twin
	peers      map[string]string // domain -> office name, where it differs from the default
	witnesses  []string
	witnessFor []string
	wrap       func(http.Handler) http.Handler
	// skipStartCheck publishes without asking the witnesses first, as an
	// operator who changed the code would.
	skipStartCheck bool
}

type ktWorld struct {
	*world
	dirs     map[string]string
	order    []string
	cfgs     map[string]Config
	specs    map[string]ktSpec
	handlers map[string]*atomic.Value // http.Handler, swapped on restart
}

func newKTWorld(t *testing.T, specs ...ktSpec) *ktWorld {
	t.Helper()
	w := &ktWorld{world: &world{t: t, clk: &clock{t: time.Unix(1_900_000_000, 0)}, offices: map[string]*testOffice{}},
		dirs: map[string]string{}, cfgs: map[string]Config{}, specs: map[string]ktSpec{}, handlers: map[string]*atomic.Value{}}
	srvs := map[string]*httptest.Server{}
	urls := map[string]string{}
	for _, s := range specs {
		srv := httptest.NewUnstartedServer(nil)
		srvs[s.name] = srv
		urls[s.name] = "http://" + srv.Listener.Addr().String()
	}
	for _, s := range specs {
		peers := map[string]string{}
		for _, o := range specs {
			if o.name == o.domain {
				peers[o.domain] = urls[o.name]
			}
		}
		for d, name := range s.peers {
			peers[d] = urls[name]
		}
		dir := t.TempDir()
		if s.keysFrom != "" {
			for _, f := range []string{"domain.key", "vrf.key"} {
				data, err := os.ReadFile(filepath.Join(w.dirs[s.keysFrom], f))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, f), data, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// The twin's operator binds its new database to the key, as
			// the office does only for a key it makes itself.
			b, ok, err := w.offices[s.keysFrom].store.KTBound(context.Background())
			if err != nil || !ok {
				t.Fatalf("binding of %s: %v %v", s.keysFrom, ok, err)
			}
			st, err := store.Open(filepath.Join(dir, "postoffice.db"))
			if err != nil {
				t.Fatal(err)
			}
			if err := st.KTBind(context.Background(), b); err != nil {
				t.Fatal(err)
			}
			st.Close()
		}
		w.dirs[s.name] = dir
		cfg := Config{
			Domains:      []string{s.domain},
			APIBase:      urls[s.name],
			DataDir:      dir,
			CacheBytes:   64 << 20,
			Registration: RegistrationOpen,
			Peers:        peers,
			Now:          w.clk.Now,
			Logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
			KTWitnesses:  s.witnesses,
			KTWitnessFor: s.witnessFor,
			noFullFsync:  true,
			answerStep:   -1,
		}
		o, err := w.open(s, cfg)
		if err != nil {
			t.Fatal(err)
		}
		hv := &atomic.Value{}
		w.handlers[s.name] = hv
		w.serve(s, o)
		srv := srvs[s.name]
		srv.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { hv.Load().(http.Handler).ServeHTTP(rw, r) })
		srv.Start()
		name := s.name
		t.Cleanup(func() { srv.Close(); w.offices[name].Close() })
		w.offices[s.name] = &testOffice{Office: o, base: urls[s.name], srv: srv}
		w.order = append(w.order, s.name)
	}
	return w
}

func (w *ktWorld) open(s ktSpec, cfg Config) (*Office, error) {
	o, err := New(cfg)
	if err != nil {
		return nil, err
	}
	// Every test registers and sends from the same loopback IP and address.
	o.registerLimit = newNetLimiter(1e6, 1000, 1e6, 1000, 1e6)
	o.challengeLimit = newNarrowLimiter(1e6, 1000, 1e6)
	o.rebindLimit = newNetLimiter(1e6, 1000, 1e6, 1000, 1e6)
	o.sendLimit = newLimiter(1e6, 10000)
	w.t.Cleanup(trackOffice(cfg.Domains[0], o))
	if s.skipStartCheck {
		o.kt.start.done = true
	}
	// The operator removes -kt-new-generation once the office started
	// with it (docs/key-transparency.md): later restarts run without it.
	cfg.KTNewGeneration = 0
	w.cfgs[s.name], w.specs[s.name] = cfg, s
	return o, nil
}

func (w *ktWorld) serve(s ktSpec, o *Office) {
	var h http.Handler = o.Handler()
	if s.wrap != nil {
		h = s.wrap(h)
	}
	w.handlers[s.name].Store(h)
}

// restart stops an office and starts it again on its data directory, with
// its configuration changed by change, and with the database replaced by
// the file restore if it is not empty.
func (w *ktWorld) restart(name, restore string, change func(*Config)) error {
	w.t.Helper()
	old := w.offices[name]
	old.Close()
	if restore != "" {
		db := filepath.Join(w.dirs[name], "postoffice.db")
		for _, f := range []string{db + "-wal", db + "-shm"} {
			if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
				w.t.Fatal(err)
			}
		}
		data, err := os.ReadFile(restore)
		if err != nil {
			w.t.Fatal(err)
		}
		if err := os.WriteFile(db, data, 0o600); err != nil {
			w.t.Fatal(err)
		}
	}
	cfg := w.cfgs[name]
	if change != nil {
		change(&cfg)
	}
	o, err := w.open(w.specs[name], cfg)
	if err != nil {
		// Keep a working office for the cleanup, or the closed one if the
		// office does not start at all; restart it again to go on.
		o2, err2 := w.open(w.specs[name], w.cfgs[name])
		if err2 != nil {
			return err
		}
		w.offices[name] = &testOffice{Office: o2, base: old.base, srv: old.srv}
		w.serve(w.specs[name], o2)
		return err
	}
	w.offices[name] = &testOffice{Office: o, base: old.base, srv: old.srv}
	w.serve(w.specs[name], o)
	return nil
}

// backup copies the database of an office, consistently, to a new file.
func (w *ktWorld) backup(name string) string {
	w.t.Helper()
	path := filepath.Join(w.t.TempDir(), "backup.db")
	db := w.db(name)
	execSQL(w.t, db, `VACUUM INTO ?`, path)
	db.Close()
	return path
}

// userAt registers an address at the named office.
func (w *ktWorld) userAt(name, address string, pol func(string) kt.Policy) *client.Client {
	w.t.Helper()
	d, err := dearpost.NewDevice(address, nil, w.clk.Now())
	if err != nil {
		w.t.Fatal(err)
	}
	return w.clientFor(name, d, pol, true)
}

func (w *ktWorld) clientFor(name string, d *dearpost.Device, pol func(string) kt.Policy, register bool) *client.Client {
	w.t.Helper()
	c := client.New(w.offices[name].base, d)
	c.Now = w.clk.Now
	c.KT = kt.NewVerifier()
	c.KT.Now = w.clk.Now
	c.KT.Policy = pol
	if register {
		if _, err := c.Register(context.Background(), 10); err != nil {
			w.t.Fatalf("register %s: %v", d.Address, err)
		}
	}
	return c
}

// epoch lets an hour pass and closes the epoch of the named offices, or of
// all of them in the order they were made.
func (w *ktWorld) epoch(names ...string) {
	w.t.Helper()
	w.clk.Advance(time.Hour)
	if len(names) == 0 {
		names = w.order
	}
	for _, n := range names {
		if err := w.offices[n].kt.closeEpoch(context.Background()); err != nil {
			w.t.Fatalf("close epoch of %s: %v", n, err)
		}
	}
}

// db opens the database of an office the way a malicious operator would.
func (w *ktWorld) db(name string) *sql.DB {
	w.t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(w.dirs[name], "postoffice.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		w.t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	w.t.Cleanup(func() { db.Close() })
	return db
}

func execSQL(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// wantAlarm checks that err is an alarm of kind whose evidence verifies
// under the domain key of the office that really serves the log.
func (w *ktWorld) wantAlarm(err error, kind string) *dearpost.KTEvidence {
	w.t.Helper()
	var a *kt.AlarmError
	if !errors.As(err, &a) || a.Evidence == nil || a.Evidence.Kind != kind {
		w.t.Fatalf("want %s alarm, got %v", kind, err)
	}
	w.verifyEvidence(*a.Evidence)
	return a.Evidence
}

func (w *ktWorld) verifyEvidence(ev dearpost.KTEvidence) {
	w.t.Helper()
	o, ok := w.offices[ev.Descriptor.Domain]
	if !ok {
		w.t.Fatalf("evidence about an unknown log %s", ev.Descriptor.Domain)
	}
	if err := kt.VerifyEvidence(ev, o.DomainKey()); err != nil {
		w.t.Fatalf("evidence does not verify: %v", err)
	}
}

// head returns a stored head of an office's log.
func (w *ktWorld) head(name string, epoch uint64) store.KTHead {
	w.t.Helper()
	var h store.KTHead
	if err := w.offices[name].store.KTRead(context.Background(), func(r store.KTReader) error {
		var err error
		h, err = r.Head(context.Background(), epoch)
		return err
	}); err != nil {
		w.t.Fatalf("head %d of %s: %v", epoch, name, err)
	}
	return h
}

// meta returns the state of an office's log.
func (w *ktWorld) meta(name string) store.KTMeta {
	w.t.Helper()
	m, err := w.offices[name].kt.meta(context.Background())
	if err != nil {
		w.t.Fatal(err)
	}
	return m
}

// prune prunes an office's log as the epoch close does, to the end.
func (w *ktWorld) prune(name string, published, keepUpdates, keepSigs uint64) {
	w.t.Helper()
	for {
		more, err := w.offices[name].store.KTPrune(context.Background(), published, keepUpdates, keepSigs, ktPruneBatch, w.clk.Now())
		if err != nil {
			w.t.Fatal(err)
		}
		if !more {
			return
		}
	}
}

func addDevice(t *testing.T, c *client.Client, now time.Time) *dearpost.Device {
	t.Helper()
	ctx := context.Background()
	rec, err := c.Lookup(ctx, c.Device.Address)
	if err != nil {
		t.Fatal(err)
	}
	d2, err := dearpost.NewDevice(c.Device.Address, c.Device.Identity, now)
	if err != nil {
		t.Fatal(err)
	}
	next, err := dearpost.NewRecord(c.Device.Identity, rec.Address, rec.Version+1, append(rec.Devices, d2.Cert), rec.Revoked)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.UpdateRecord(ctx, next); err != nil {
		t.Fatalf("update record: %v", err)
	}
	return d2
}

func TestKTLookups(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"}, ktSpec{name: "b.test", domain: "b.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	carl := w.userAt("b.test", "carl@b.test", nil)

	// A fresh address is promised for the next epoch.
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("pending lookup: %v", err)
	}
	if a, _ := bob.KT.Anchor("alice@a.test"); a.Promise == nil || a.Version != 1 {
		t.Fatalf("anchor %+v", a)
	}
	// An unknown address comes with the proof of an empty index.
	if _, err := bob.Lookup(ctx, "absent@a.test"); !client.IsCode(err, dearpost.ErrCodeNoSuchAddress) {
		t.Fatalf("absent address: %v", err)
	}

	w.epoch("a.test", "b.test")
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("lookup in the tree: %v", err)
	}
	if _, err := carl.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if a, _ := bob.KT.Anchor("alice@a.test"); a.Promise != nil || a.Epoch != 1 {
		t.Fatalf("anchor after the epoch %+v", a)
	}

	// Three changes, one per epoch; Carl knew version 1 and gets the steps.
	for i := 0; i < 3; i++ {
		addDevice(t, alice, w.clk.Now())
		if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
			t.Fatalf("pending change %d: %v", i, err)
		}
		w.epoch("a.test", "b.test")
	}
	if _, err := carl.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("lookup with steps back: %v", err)
	}
	if a, _ := carl.KT.Anchor("alice@a.test"); a.Version != 4 {
		t.Fatalf("carl's anchor %+v", a)
	}

	// Letters carry seen heads, and they agree with the recipient's view.
	if _, err := bob.Send(ctx, "alice@a.test", "Dear Alice.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters := openAll(t, alice)
	if len(letters) != 1 || len(letters[0].SeenHeads) != 2 {
		t.Fatalf("letters %+v", letters)
	}
	if err := alice.CheckSeenHeads(ctx, letters[0].SeenHeads); err != nil {
		t.Fatalf("seen heads: %v", err)
	}

	// So many versions of one address wait for the tree that one place is
	// left, for a revocation.
	for range kt.MaxPendingChanges {
		addDevice(t, alice, w.clk.Now())
	}
	d, _ := dearpost.NewDevice(alice.Device.Address, alice.Device.Identity, w.clk.Now())
	rec, err := alice.Lookup(ctx, alice.Device.Address)
	if err != nil {
		t.Fatal(err)
	}
	next, _ := dearpost.NewRecord(alice.Device.Identity, rec.Address, rec.Version+1, append(rec.Devices, d.Cert), nil)
	if err := alice.UpdateRecord(ctx, next); !client.IsCode(err, dearpost.ErrCodeRateLimited) {
		t.Fatalf("another device with %d versions waiting: %v", kt.MaxPendingChanges, err)
	}
	last := rec.Devices[len(rec.Devices)-1].DeviceID
	next, _ = dearpost.NewRecord(alice.Device.Identity, rec.Address, rec.Version+1, rec.Devices, [][]byte{last})
	if err := alice.UpdateRecord(ctx, next); err != nil {
		t.Fatalf("a revocation with %d versions waiting: %v", kt.MaxPendingChanges, err)
	}
	// They enter one per epoch, and a lookup during that time verifies.
	for i := range kt.MaxPendingVersions {
		w.epoch("a.test")
		if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
			t.Fatalf("draining epoch %d: %v", i, err)
		}
	}
	if a, _ := bob.KT.Anchor("alice@a.test"); a.Promise != nil || a.Version != 4+kt.MaxPendingVersions {
		t.Fatalf("anchor after draining %+v", a)
	}
}

func TestKTMonitor(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	known := map[string]bool{string(alice.Device.ID): true}
	owner := kt.Owner{KnownDevice: func(id []byte) bool { return known[string(id)] }}

	if ev, err := alice.Monitor(ctx, owner); err != nil || len(ev) != 0 {
		t.Fatalf("first check: %v %+v", err, ev)
	}
	w.epoch("a.test")
	// Alice adds her laptop from her phone: news for this device, not an
	// alarm.
	// Looking up its own address does not hide the change from the
	// history check (section 16.8).
	if _, err := alice.Lookup(ctx, alice.Device.Address); err != nil {
		t.Fatal(err)
	}
	phone := w.clientFor("a.test", alice.Device, nil, false)
	laptop := addDevice(t, phone, w.clk.Now())
	known[string(laptop.ID)] = true
	ev, err := alice.Monitor(ctx, owner)
	if err != nil || len(ev) != 1 || ev[0].Kind != kt.EventDeviceAdded || ev[0].Alarm() {
		t.Fatalf("laptop: %v %+v", err, ev)
	}
	// The phone checked its own change when it uploaded it: its history
	// check reports nothing, before and after the epoch keeps the promise.
	if ev, err := phone.Monitor(ctx, owner); err != nil || len(ev) != 0 {
		t.Fatalf("own change reported: %v %+v", err, ev)
	}
	w.epoch("a.test")
	if ev, err := phone.Monitor(ctx, owner); err != nil || len(ev) != 0 {
		t.Fatalf("own change reported after the epoch: %v %+v", err, ev)
	}

	// The operator binds the address to a key of its own, behind the
	// owner's back. Alice's devices are no longer in the record, but they
	// may read the history for 30 days.
	rec, _ := alice.Lookup(ctx, alice.Device.Address)
	evil, _ := dearpost.NewDevice(alice.Device.Address, nil, w.clk.Now())
	forged, _ := dearpost.NewRecord(evil.Identity, rec.Address, rec.Version+1, []dearpost.DeviceCertificate{evil.Cert}, nil)
	if err := w.offices["a.test"].store.UpdateRecord(ctx, forged.Address, rec.Version, forged.Version, dearpost.MustMarshal(forged), nil, w.clk.Now()); err != nil {
		t.Fatal(err)
	}

	ev, err = alice.Monitor(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	var alarms []kt.Event
	for _, e := range ev {
		if e.Alarm() {
			alarms = append(alarms, e)
		}
	}
	// The new identity is an alarm at once; the device the owner's devices
	// do not know is one once its grace period ends without them learning
	// it (section 16.8).
	if len(alarms) != 1 || alarms[0].Kind != kt.AlarmIdentityChanged || ev[len(ev)-1].Kind != kt.EventDeviceUnconfirmed {
		t.Fatalf("alarms %+v", ev)
	}
	w.verifyEvidence(*alarms[0].Evidence)
	w.clk.Advance(kt.DeviceGrace - time.Hour)
	w.epoch("a.test")
	ev, err = alice.Monitor(ctx, owner)
	if err != nil || len(ev) != 1 || ev[0].Kind != kt.AlarmUnknownDevice || !ev[0].Alarm() {
		t.Fatalf("after the grace period: %v %+v", err, ev)
	}
	w.verifyEvidence(*ev[0].Evidence)
	// Once the forged version is in the tree, a device that checks from
	// the start sees it with a path.
	w.epoch("a.test")
	other := w.clientFor("a.test", alice.Device, nil, false)
	ev, err = other.Monitor(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range ev {
		if e.Kind == kt.AlarmIdentityChanged {
			found = true
			if e.Evidence.First == nil || e.Evidence.First.Promise != nil || e.Evidence.First.Leaf == nil {
				t.Fatalf("tree evidence %+v", e.Evidence)
			}
			w.verifyEvidence(*e.Evidence)
		}
	}
	if !found {
		t.Fatalf("forged version not reported: %+v", ev)
	}

	// The operator also locks Alice's devices out. The refusals are
	// answers, so after 48 hours without a successful check of her own
	// address her device raises an alarm (section 16.8).
	execSQL(t, w.db("a.test"), `DELETE FROM kt_former_devices`)
	if _, err := other.Monitor(ctx, owner); !client.IsCode(err, dearpost.ErrCodeUnauthorized) {
		t.Fatalf("locked out device: %v", err)
	}
	// The device keeps checking, every 12 hours.
	var alarm *kt.AlarmError
	for i := 0; i < 4; i++ {
		if errors.As(err, &alarm) {
			t.Fatalf("alarm after %d checks: %v", i, err)
		}
		w.clk.Advance(kt.OwnCheckOverdue / 4)
		_, err = other.Monitor(ctx, owner)
	}
	if !errors.As(err, &alarm) {
		t.Fatalf("no alarm after %s locked out: %v", kt.OwnCheckOverdue, err)
	}
}

// TestKTFormerDevice checks that a device removed from an address reads
// its history for 30 days and not longer (section 16.8).
func TestKTFormerDevice(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	tablet := addDevice(t, alice, w.clk.Now())
	w.epoch()
	rec, err := alice.Lookup(ctx, "alice@a.test")
	if err != nil {
		t.Fatal(err)
	}
	var keep []dearpost.DeviceCertificate
	for _, d := range rec.Devices {
		if !bytes.Equal(d.DeviceID, tablet.ID) {
			keep = append(keep, d)
		}
	}
	next, _ := dearpost.NewRecord(alice.Device.Identity, rec.Address, rec.Version+1, keep, [][]byte{tablet.ID})
	if err := alice.UpdateRecord(ctx, next); err != nil {
		t.Fatal(err)
	}
	w.epoch()
	tc := w.clientFor("a.test", tablet, nil, false)
	if _, err := tc.Monitor(ctx, kt.Owner{}); err != nil {
		t.Fatalf("removed device within 30 days: %v", err)
	}
	w.clk.Advance(kt.HistoryWindow)
	w.epoch()
	if _, err := tc.Monitor(ctx, kt.Owner{}); !client.IsCode(err, dearpost.ErrCodeUnauthorized) {
		t.Fatalf("removed device after 30 days: %v", err)
	}
	// An address that does not exist is not found, not an error of the
	// office, for a device that may read it.
	ghost, _ := dearpost.NewDevice("ghost@a.test", nil, w.clk.Now())
	gc := w.clientFor("a.test", ghost, nil, false)
	if _, err := gc.Monitor(ctx, kt.Owner{}); !client.IsCode(err, dearpost.ErrCodeUnauthorized) {
		t.Fatalf("unknown address: %v", err)
	}
}

// tamper rewrites answers of an office about one address.
type tamper struct {
	path string
	mode atomic.Value // func(body []byte) (int, []byte), nil = pass
}

func (tp *tamper) wrap(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, _ := tp.mode.Load().(func([]byte, int) (int, []byte))
		if f == nil || !strings.HasPrefix(r.URL.Path, tp.path) {
			h.ServeHTTP(w, r)
			return
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		status, body := f(rec.Body.Bytes(), rec.Code)
		w.Header().Set("Content-Type", dearpost.ContentType)
		w.WriteHeader(status)
		w.Write(body)
	})
}

// Every post office keeps a log, so a client accepts no answer without a
// proof, from its first contact with a domain on (PROTOCOL.md, section
// 16.7). The sender's own post office, which relays lookups and claims,
// cannot make up a record for a domain the client has never met, or say
// that an address there does not exist, by leaving the proof out: the
// letter waits, and goes once the answers carry their proofs again.
func TestKTNoProofAtFirstContact(t *testing.T) {
	var drop atomic.Bool
	evil, _ := dearpost.NewDevice("alice@a.test", nil, time.Unix(1_900_000_000, 0))
	forged, _ := dearpost.NewRecord(evil.Identity, "alice@a.test", 1, []dearpost.DeviceCertificate{evil.Cert}, nil)
	wrap := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !drop.Load() || !strings.HasPrefix(r.URL.Path, "/v0/address/") || !strings.Contains(r.URL.Path, "@a.test") {
				h.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			var out []byte
			switch {
			case rec.Code == http.StatusNotFound:
				var er dearpost.ErrorResponse
				dearpost.Unmarshal(rec.Body.Bytes(), &er)
				er.KTProof = nil
				out = dearpost.MustMarshal(er)
			case strings.HasSuffix(r.URL.Path, "/prekeys"):
				keys, _ := evil.MakePrekeys(1, false, time.Unix(1_900_000_000, 0))
				out = dearpost.MustMarshal(dearpost.PrekeyBundle{Record: forged, Prekeys: keys})
			default:
				out = dearpost.MustMarshal(dearpost.LookupResponse{Record: forged})
			}
			w.Header().Set("Content-Type", dearpost.ContentType)
			w.Header().Set(dearpost.HeaderTime, rec.Header().Get(dearpost.HeaderTime))
			w.WriteHeader(rec.Code)
			w.Write(out)
		})
	}
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"}, ktSpec{name: "b.test", domain: "b.test", wrap: wrap})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	w.epoch("a.test", "b.test")

	drop.Store(true)
	noProof := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, client.ErrKTDown) || !errors.Is(err, kt.ErrNoProof) || client.IsCode(err, dearpost.ErrCodeNoSuchAddress) {
			t.Fatalf("%s without proof at first contact: %v", what, err)
		}
	}
	_, err := bob.Lookup(ctx, "alice@a.test")
	noProof("record", err)
	_, err = bob.Claim(ctx, "alice@a.test")
	noProof("claim", err)
	_, err = bob.Lookup(ctx, "nobody@a.test")
	noProof("no-such-address", err)
	_, err = bob.Send(ctx, "alice@a.test", "Hello", client.SendOptions{})
	noProof("send", err)
	if bob.KT.KnowsDomain("a.test") {
		t.Fatal("the domain became known by answers without proof")
	}

	drop.Store(false)
	if _, err := bob.Send(ctx, "alice@a.test", "Hello", client.SendOptions{}); err != nil {
		t.Fatalf("with proofs again: %v", err)
	}
	wantLetter(t, alice, "Hello")
}

func TestKTKeyNotInTree(t *testing.T) {
	tp := &tamper{path: "/v0/federation/address/alice@a.test"}
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test", wrap: tp.wrap}, ktSpec{name: "b.test", domain: "b.test"})
	ctx := context.Background()
	w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	w.epoch("a.test", "b.test")
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	evil, _ := dearpost.NewDevice("alice@a.test", nil, w.clk.Now())
	forged, _ := dearpost.NewRecord(evil.Identity, "alice@a.test", 1, []dearpost.DeviceCertificate{evil.Cert}, nil)

	// The office swaps in a key that is not in the tree.
	tp.mode.Store(func(body []byte, status int) (int, []byte) {
		var lr dearpost.LookupResponse
		dearpost.Unmarshal(body, &lr)
		lr.Record = forged
		return status, dearpost.MustMarshal(lr)
	})
	if _, err := bob.Lookup(ctx, "alice@a.test"); !errors.Is(err, kt.ErrInvalid) {
		t.Fatalf("key outside the tree accepted: %v", err)
	}
	// It claims a newer version that was never promised.
	tp.mode.Store(func(body []byte, status int) (int, []byte) {
		var lr dearpost.LookupResponse
		dearpost.Unmarshal(body, &lr)
		f := forged
		f.Version = 2
		f.Sign(evil.Identity)
		lr.Record = f
		return status, dearpost.MustMarshal(lr)
	})
	if _, err := bob.Lookup(ctx, "alice@a.test"); !errors.Is(err, kt.ErrInvalid) {
		t.Fatalf("unpromised version accepted: %v", err)
	}
	// It drops the proof.
	tp.mode.Store(func(body []byte, status int) (int, []byte) {
		var lr dearpost.LookupResponse
		dearpost.Unmarshal(body, &lr)
		lr.KTProof = nil
		return status, dearpost.MustMarshal(lr)
	})
	if _, err := bob.Lookup(ctx, "alice@a.test"); !errors.Is(err, kt.ErrNoProof) {
		t.Fatalf("answer without proof accepted: %v", err)
	}
	// It claims the address does not exist, to push the sender to email.
	tp.mode.Store(func([]byte, int) (int, []byte) {
		return http.StatusNotFound, dearpost.MustMarshal(dearpost.ErrorResponse{Error: dearpost.ErrCodeNoSuchAddress})
	})
	if _, err := bob.Lookup(ctx, "alice@a.test"); !errors.Is(err, client.ErrKTDown) {
		t.Fatalf("hidden address accepted: %v", err)
	}
	// Sending is refused in all these cases, and works again when the
	// office stops lying.
	if _, err := bob.Send(ctx, "alice@a.test", "Hello", client.SendOptions{}); err == nil {
		t.Fatal("letter sealed without a valid proof")
	}
	tp.mode.Store((func([]byte, int) (int, []byte))(nil))
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("honest answer: %v", err)
	}
}

func TestKTBrokenPromise(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"}, ktSpec{name: "b.test", domain: "b.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	w.epoch("a.test", "b.test")
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	addDevice(t, alice, w.clk.Now())
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	// The office postpones the promised version: it is not in the tree of
	// the promised epoch.
	db := w.db("a.test")
	execSQL(t, db, `UPDATE kt_versions SET epoch = epoch + 5 WHERE version = 2`)
	execSQL(t, db, `UPDATE kt_queue SET epoch = epoch + 5 WHERE version = 2`)
	w.epoch("a.test", "b.test")
	// Bob's client checks the promises that are due by itself.
	w.clk.Advance(kt.PromiseCheckDelay)
	if due := bob.KT.DuePromises(); !slices.Contains(due, "alice@a.test") {
		t.Fatalf("due promises %v", due)
	}
	err := bob.CheckPromises(ctx, 10)
	ev := w.wantAlarm(err, dearpost.EvidenceBrokenPromise)
	if ev.First == nil || ev.First.Promise == nil || ev.First.Promise.Version != 2 {
		t.Fatalf("evidence %+v", ev)
	}
}

func TestKTSplitView(t *testing.T) {
	policy := func(w *ktWorld) func(string) kt.Policy {
		return func(domain string) kt.Policy {
			if domain != "a.test" {
				return kt.Policy{}
			}
			return kt.Policy{Witnesses: kt.WitnessPolicy{Keys: map[string]dearpost.HybridPublicKey{"w.test": w.offices["w.test"].DomainKey()}, Quorum: 1}}
		}
	}
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
		// The same office, with the same keys, keeps a second tree...
		ktSpec{name: "a.test/twin", domain: "a.test", keysFrom: "a.test", witnesses: []string{"w.test"}, skipStartCheck: true},
		ktSpec{name: "b.test", domain: "b.test"},
		// ...and shows it to everyone at c.test.
		ktSpec{name: "c.test", domain: "c.test", peers: map[string]string{"a.test": "a.test/twin"}},
	)
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	w.userAt("a.test/twin", "alice@a.test", nil) // the operator's own "alice"
	bob := w.userAt("b.test", "bob@b.test", nil)
	carol := w.userAt("c.test", "carol@c.test", nil)
	dave := w.userAt("c.test", "dave@c.test", policy(w))
	w.epoch("a.test", "a.test/twin", "b.test", "c.test", "w.test")

	// The witness cosigned the first head it saw and caught the second.
	h1 := w.head("a.test", 1)
	h2 := w.head("a.test/twin", 1)
	if bytes.Equal(h1.Chain, h2.Chain) {
		t.Fatal("the twin did not fork")
	}
	evs, err := w.offices["w.test"].store.KTWitnessEvidenceOf(ctx, "a.test", 100)
	if err != nil || len(evs) != 1 {
		t.Fatalf("witness evidence: %v %d", err, len(evs))
	}
	var ev dearpost.KTEvidence
	if err := dearpost.Unmarshal(evs[0], &ev); err != nil {
		t.Fatal(err)
	}
	w.verifyEvidence(ev)

	// Each side alone looks consistent.
	rec, err := bob.Lookup(ctx, "alice@a.test")
	if err != nil || !rec.IdentityKey.Equal(alice.Device.Identity.Public()) {
		t.Fatalf("bob: %v", err)
	}
	rec, err = carol.Lookup(ctx, "alice@a.test")
	if err != nil || rec.IdentityKey.Equal(alice.Device.Identity.Public()) {
		t.Fatalf("carol should see the twin: %v", err)
	}
	// A client that requires the witness refuses the twin's head.
	if _, err := dave.Lookup(ctx, "alice@a.test"); !errors.Is(err, kt.ErrWitnesses) {
		t.Fatalf("head without the witness accepted: %v", err)
	}

	// Gossip: Alice's letter to Carol carries the head Alice verified.
	if _, err := alice.Monitor(ctx, kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Send(ctx, "carol@c.test", "Dear Carol.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters := openAll(t, carol)
	if len(letters) != 1 {
		t.Fatalf("carol got %d letters", len(letters))
	}
	err = carol.CheckSeenHeads(ctx, letters[0].SeenHeads)
	w.wantAlarm(err, dearpost.EvidenceSplitView)

	// A head of a later epoch that does not continue Carol's is caught too.
	w.epoch("a.test", "a.test/twin")
	if _, err := alice.Monitor(ctx, kt.Owner{}); err != nil {
		t.Fatal(err)
	}
	erin := w.userAt("c.test", "erin@c.test", nil)
	if _, err := erin.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := alice.Send(ctx, "erin@c.test", "Dear Erin.", client.SendOptions{}); err != nil {
		t.Fatal(err)
	}
	letters = openAll(t, erin)
	w.epoch("a.test", "a.test/twin")
	if _, err := erin.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	err = erin.CheckSeenHeads(ctx, letters[0].SeenHeads)
	w.wantAlarm(err, dearpost.EvidenceSplitView)
}

func TestKTWitnessCatchUp(t *testing.T) {
	var down atomic.Bool
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if down.Load() && strings.HasPrefix(r.URL.Path, "/v0/federation/kt/cosign/") {
					rw.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				h.ServeHTTP(rw, r)
			})
		}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
		ktSpec{name: "b.test", domain: "b.test"},
	)
	ctx := context.Background()
	a := w.offices["a.test"]
	wit := w.offices["w.test"]
	pol := func(domain string) kt.Policy {
		if domain != "a.test" {
			return kt.Policy{}
		}
		return kt.Policy{Witnesses: kt.WitnessPolicy{Keys: map[string]dearpost.HybridPublicKey{"w.test": wit.DomainKey()}, Quorum: 1}}
	}
	cosigned := func(e uint64) bool {
		h := w.head("a.test", e)
		var cs []dearpost.Cosignature
		dearpost.Unmarshal(h.Cosigs, &cs)
		return len(cs) == 1 && cs[0].Witness == "w.test"
	}
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	if !cosigned(1) {
		t.Fatal("epoch 1 not cosigned")
	}
	// The witness is away for three epochs.
	down.Store(true)
	for i := 0; i < 3; i++ {
		w.userAt("a.test", "user"+string(rune('a'+i))+"@a.test", nil)
		w.epoch()
	}
	down.Store(false)
	w.userAt("a.test", "late@a.test", nil)
	w.epoch() // epoch 5: the witness is behind and catches up
	wit.kt.witness.wait()
	w.clk.Advance(2 * time.Minute)
	a.kt.retryCosigs(ctx)
	if !cosigned(5) {
		t.Fatal("epoch 5 not cosigned after the catch-up")
	}
	bob := w.userAt("b.test", "bob@b.test", pol)
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("lookup with a witness quorum: %v", err)
	}

	// Away again, and meanwhile the office drops updates it must still
	// serve: the witness does not cross the gap, and it cosigns no later
	// head, however old the gap becomes (section 16.9).
	down.Store(true)
	for i := 0; i < 3; i++ {
		w.epoch() // epochs 6 to 8
	}
	w.prune("a.test", 8, 0, ktKeepSigs) // drops the updates of epochs 6 and 7
	down.Store(false)
	w.epoch() // epoch 9
	wit.kt.witness.wait()
	w.clk.Advance(2 * time.Minute)
	a.kt.retryCosigs(ctx)
	wit.kt.witness.wait()
	if cosigned(9) {
		t.Fatal("epoch 9 cosigned across a withheld update")
	}
	if st, err := wit.store.KTWitnessed(ctx, "a.test"); err != nil || st.StalledEpoch == nil || *st.StalledEpoch != 6 {
		t.Fatalf("witness not stalled at epoch 6: %+v %v", st, err)
	}
	w.clk.Advance(kt.UpdateRetention)
	w.epoch() // epoch 10, with the gap older than any update is kept
	wit.kt.witness.wait()
	w.clk.Advance(time.Minute)
	a.kt.retryCosigs(ctx)
	wit.kt.witness.wait()
	if cosigned(10) {
		t.Fatal("epoch 10 cosigned after the withheld update aged")
	}
	if n, err := wit.store.KTWitnessStalledCount(ctx); err != nil || n != 1 {
		t.Fatalf("stalled logs %d %v", n, err)
	}
	// A client requiring the witness no longer accepts heads of a.test.
	carl := w.userAt("b.test", "carl@b.test", pol)
	if _, err := carl.Lookup(ctx, "alice@a.test"); !errors.Is(err, kt.ErrWitnesses) {
		t.Fatalf("head without the stalled witness accepted: %v", err)
	}
}

// TestKTWitnessCrossesExpiredGap checks that a witness that was away for
// longer than updates are kept crosses the gap, unaudited, and cosigns
// again after it.
func TestKTWitnessCrossesExpiredGap(t *testing.T) {
	var down atomic.Bool
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if down.Load() && strings.HasPrefix(r.URL.Path, "/v0/federation/kt/") {
					rw.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				h.ServeHTTP(rw, r)
			})
		}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	ctx := context.Background()
	a := w.offices["a.test"]
	wit := w.offices["w.test"]
	cosigned := func(e uint64) bool {
		var cs []dearpost.Cosignature
		dearpost.Unmarshal(w.head("a.test", e).Cosigs, &cs)
		return len(cs) == 1
	}
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch() // epoch 1, cosigned
	down.Store(true)
	w.epoch() // epoch 2
	w.clk.Advance(kt.UpdateRetention)
	w.epoch() // epoch 3
	w.epoch() // epoch 4
	// The update of epoch 2 is past its retention; epochs 3 and 4 are not.
	w.prune("a.test", 4, 1, ktKeepSigs)
	down.Store(false)
	w.epoch() // epoch 5
	wit.kt.witness.wait()
	w.clk.Advance(time.Minute)
	a.kt.retryCosigs(ctx)
	if !cosigned(5) {
		t.Fatal("epoch 5 not cosigned after the gap")
	}
	if h, err := wit.store.KTWitnessChain(ctx, "a.test", 2); err != nil || h.Audited {
		t.Fatalf("head across the gap: audited %v, %v", h.Audited, err)
	}
	if h, err := wit.store.KTWitnessChain(ctx, "a.test", 3); err != nil || !h.Audited {
		t.Fatalf("head after the gap: audited %v, %v", h.Audited, err)
	}
}

func TestKTRestart(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	w.userAt("a.test", "alice@a.test", nil)
	w.userAt("a.test", "bobby@a.test", nil)
	o := w.offices["a.test"].Office
	w.clk.Advance(time.Hour)

	// Interrupted after the head of epoch 1 was signed and stored, before
	// it was published: the same head is published later.
	m, err := o.store.KTSeal(ctx, 1, w.clk.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	u, _, err := o.kt.build(ctx, m, 1)
	if err != nil {
		t.Fatal(err)
	}
	w.clk.Advance(time.Minute)
	if err := o.kt.closeEpoch(ctx); err != nil {
		t.Fatal(err)
	}
	h1 := w.head("a.test", 1)
	if !bytes.Equal(h1.Chain, u.Head.Head.Chain()) {
		t.Fatal("published head differs from the signed one")
	}

	// Interrupted while writing nodes of epoch 2: the build is undone and
	// done again, giving the same head.
	w.userAt("a.test", "carol@a.test", nil)
	w.userAt("a.test", "daisy@a.test", nil)
	w.clk.Advance(time.Hour)
	if m, err = o.store.KTSeal(ctx, 2, w.clk.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	u, _, err = o.kt.build(ctx, m, 2)
	if err != nil {
		t.Fatal(err)
	}
	db := w.db("a.test")
	execSQL(t, db, `DELETE FROM kt_heads WHERE epoch = 2`)
	execSQL(t, db, `DELETE FROM kt_updates WHERE epoch = 2`)
	execSQL(t, db, `UPDATE kt_nodes SET hash = randomblob(32) WHERE epoch = 2`)
	if err := o.kt.closeEpoch(ctx); err != nil {
		t.Fatal(err)
	}
	h2 := w.head("a.test", 2)
	if !bytes.Equal(h2.Chain, u.Head.Head.Chain()) {
		t.Fatal("rebuilt head differs")
	}
	v := kt.NewVerifier()
	v.Now = w.clk.Now
	for _, a := range []string{"alice@a.test", "bobby@a.test", "carol@a.test", "daisy@a.test"} {
		rec, p, err := o.kt.proof(ctx, a, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.VerifyLookup(a, rec, p); err != nil {
			t.Fatalf("%s after the rebuild: %v", a, err)
		}
	}

	// A new office on the same data directory carries on.
	if err := w.restart("a.test", "", nil); err != nil {
		t.Fatal(err)
	}
	o2 := w.offices["a.test"].Office
	w.clk.Advance(time.Hour)
	if err := o2.kt.closeEpoch(ctx); err != nil {
		t.Fatal(err)
	}
	rec, p, err := o2.kt.proof(ctx, "alice@a.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.VerifyLookup("alice@a.test", rec, p); err != nil {
		t.Fatalf("after restart: %v", err)
	}
}

// TestKTTreeMatchesReference fills the log of an office with many
// addresses and changes over several epochs and checks every head against
// the reference store of the kt package. It also reports the bytes the log
// keeps per address (section 16.13).
func TestKTTreeMatchesReference(t *testing.T) {
	n := 3000
	if testing.Short() {
		n = 300
	}
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	o := w.offices["a.test"].Office
	ref := kt.NewMemStore()
	records := map[string][]byte{}
	versions := map[string]uint64{}
	var addrs []string
	newAddress := func(i int) {
		a := fmt.Sprintf("user%05d@a.test", i)
		rec := dearpost.RandomBytes(100)
		if err := o.store.CreateAddress(ctx, a, dearpost.RandomBytes(32), rec, dearpost.RandomBytes(dearpost.DeviceIDSize), w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		addrs = append(addrs, a)
		records[a], versions[a] = rec, 1
	}
	update := func(a string) {
		rec := dearpost.RandomBytes(100)
		if err := o.store.UpdateRecord(ctx, a, versions[a], versions[a]+1, rec, nil, w.clk.Now()); err != nil {
			t.Fatal(err)
		}
		records[a] = rec
		versions[a]++
	}
	// check closes epoch e and compares its root with the reference built
	// from the changed addresses.
	check := func(e uint64, changed []string) {
		t.Helper()
		w.epoch("a.test")
		var changes []kt.Change
		for _, a := range changed {
			idx, _ := kt.ProveIndex(o.kt.vrf, a)
			nl := kt.Leaf{Version: versions[a], Epoch: e, RecordHash: kt.RecordHashBytes(records[a])}
			c := kt.Change{Index: idx, New: nl}
			if old, ok, _ := ref.Leaf(ctx, idx, e-1); ok {
				c.Old = &old
				c.New.Prev = old.History()
			}
			if err := ref.PutLeaf(idx, c.New); err != nil {
				t.Fatal(err)
			}
			changes = append(changes, c)
		}
		var want kt.Hash
		if len(changes) == 0 {
			r, err := kt.Root(ctx, ref, e)
			if err != nil {
				t.Fatal(err)
			}
			want = r
		} else {
			slices.SortFunc(changes, func(x, y kt.Change) int { return bytes.Compare(x.Index[:], y.Index[:]) })
			b, err := kt.Build(ctx, ref, e, changes)
			if err != nil {
				t.Fatal(err)
			}
			ref.PutNodes(e, b.Nodes)
			want = b.NewRoot
		}
		h := w.head("a.test", e)
		if !bytes.Equal(h.Root, want[:]) {
			t.Fatalf("epoch %d: root differs from the reference", e)
		}
		// A sample of paths verifies against the stored root.
		for i := 0; i < len(changed); i += 1 + len(changed)/20 {
			idx, _ := kt.ProveIndex(o.kt.vrf, changed[i])
			l, p, err := kt.Prove(ctx, o.store.KTSealedTree(), e, idx)
			if err != nil || l == nil {
				t.Fatalf("prove %s: %v", changed[i], err)
			}
			root, err := kt.PathRoot(idx, l.Hash(idx), p)
			if err != nil || !bytes.Equal(root[:], h.Root) {
				t.Fatalf("path of %s does not lead to the root: %v", changed[i], err)
			}
		}
	}
	for i := 0; i < n; i++ {
		newAddress(i)
	}
	check(1, addrs)
	sizes := func() (nodes, leaves int64) {
		db := w.db("a.test")
		if err := db.QueryRow(`SELECT COALESCE(SUM(length(key) + length(hash) + 8), 0) FROM kt_nodes`).Scan(&nodes); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`SELECT COALESCE(SUM(length(idx) + length(record_hash) + length(prev) + 16), 0) FROM kt_versions`).Scan(&leaves); err != nil {
			t.Fatal(err)
		}
		return
	}
	nodes, leaves := sizes()
	t.Logf("%d addresses: %d bytes of nodes and %d bytes of leaves per address", n, nodes/int64(n), leaves/int64(n))

	// Each epoch: a tenth of the addresses change, a few new ones come.
	for e := uint64(2); e <= 4; e++ {
		var changed []string
		for i := int(e); i < len(addrs); i += 10 {
			update(addrs[i])
			changed = append(changed, addrs[i])
		}
		for i := 0; i < n/20; i++ {
			newAddress(len(addrs))
			changed = append(changed, addrs[len(addrs)-1])
		}
		check(e, changed)
	}
	// An epoch without changes keeps the root.
	check(5, nil)
	h4 := w.head("a.test", 4)
	h5 := w.head("a.test", 5)
	if !bytes.Equal(h4.Root, h5.Root) || h4.Size != h5.Size || h5.Size != uint64(len(addrs)) {
		t.Fatalf("empty epoch changed the tree: size %d, %d addresses", h5.Size, len(addrs))
	}
}

// TestKTPrune checks that what the log no longer keeps is deleted and that
// answers stay valid without it.
func TestKTPrune(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"}, ktSpec{name: "b.test", domain: "b.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	w.epoch()
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		addDevice(t, alice, w.clk.Now())
		w.epoch()
	}
	db := w.db("a.test")
	count := func(q string) (n int) {
		t.Helper()
		if err := db.QueryRow(q).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	if n := count(`SELECT COUNT(*) FROM kt_versions`); n != 4 {
		t.Fatalf("%d versions kept", n)
	}
	// As if 30 days had passed: superseded versions, old updates and old
	// signatures go; the current version and every head stay.
	m := w.meta("a.test")
	w.prune("a.test", m.Published+ktKeepVersions, 1, 1)
	if n := count(`SELECT COUNT(*) FROM kt_versions`); n != 1 {
		t.Fatalf("%d versions after pruning", n)
	}
	if n := count(`SELECT COUNT(*) FROM kt_expire`); n != 0 {
		t.Fatalf("%d expiry entries left", n)
	}
	if n := count(`SELECT COUNT(*) FROM kt_heads`); uint64(n) != m.Published+1 {
		t.Fatalf("%d heads kept", n)
	}
	// Bob knew version 1, which is gone: he gets no steps back, and his
	// client accepts the record since version 1 is older than 30 days.
	w.clk.Advance(kt.HistoryWindow)
	for i := 0; i < 2; i++ {
		w.epoch()
	}
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("lookup after pruning: %v", err)
	}
	if a, _ := bob.KT.Anchor("alice@a.test"); a.Version != 4 {
		t.Fatalf("anchor %+v", a)
	}
	// The owner's history starts where the kept versions start.
	if _, err := alice.Monitor(ctx, kt.Owner{}); err != nil {
		t.Fatalf("monitor after pruning: %v", err)
	}
}

// TestKTClaimRollback checks that a prekey claim cannot bring back a record
// from before a revocation.
func TestKTClaimRollback(t *testing.T) {
	var replace atomic.Value // func(body []byte) []byte
	captured := make(chan []byte, 1)
	wrap := func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			f, _ := replace.Load().(func([]byte) []byte)
			if f == nil || r.URL.Path != "/v0/federation/address/alice@a.test/prekeys" {
				h.ServeHTTP(w, r)
				return
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			w.Header().Set("Content-Type", dearpost.ContentType)
			w.WriteHeader(rec.Code)
			w.Write(f(rec.Body.Bytes()))
		})
	}
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test", wrap: wrap}, ktSpec{name: "b.test", domain: "b.test"})
	// Bob claims again and again without a letter; the delays for that
	// (section 13.5) are not what this test is about.
	w.offices["a.test"].ab.claims = newClaimGuard(1000)
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	w.epoch()

	// Alice adds a tablet (version 2); Bob claims while it is active and
	// the office keeps that answer.
	tablet := addDevice(t, alice, w.clk.Now())
	w.epoch()
	replace.Store(func(b []byte) []byte { captured <- bytes.Clone(b); return b })
	if _, err := bob.Claim(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	old := <-captured
	replace.Store((func([]byte) []byte)(nil))
	var oldBundle dearpost.PrekeyBundle
	if err := dearpost.Unmarshal(old, &oldBundle); err != nil || oldBundle.Record.Version != 2 {
		t.Fatalf("captured bundle: %v", err)
	}

	// She loses the tablet and revokes it (version 3).
	rec, err := alice.Lookup(ctx, "alice@a.test")
	if err != nil {
		t.Fatal(err)
	}
	next, _ := dearpost.NewRecord(alice.Device.Identity, rec.Address, rec.Version+1, rec.Devices, append(rec.Revoked, tablet.ID))
	if err := alice.UpdateRecord(ctx, next); err != nil {
		t.Fatal(err)
	}
	w.epoch()
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}

	// The office replays the old answer, or puts the old record into a
	// fresh answer: both are refused, and no letter is sealed.
	for name, f := range map[string]func([]byte) []byte{
		"replayed answer": func([]byte) []byte { return old },
		"old record, fresh proof": func(b []byte) []byte {
			var nb dearpost.PrekeyBundle
			dearpost.Unmarshal(b, &nb)
			nb.Record = oldBundle.Record
			return dearpost.MustMarshal(nb)
		},
	} {
		replace.Store(f)
		if _, err := bob.Claim(ctx, "alice@a.test"); !errors.Is(err, kt.ErrInvalid) && !errors.Is(err, kt.ErrStaleHead) {
			t.Fatalf("%s accepted: %v", name, err)
		}
		if _, err := bob.Send(ctx, "alice@a.test", "Dear Alice.", client.SendOptions{}); err == nil {
			t.Fatalf("%s: letter sealed", name)
		}
	}
	replace.Store((func([]byte) []byte)(nil))
	b, err := bob.Claim(ctx, "alice@a.test")
	if err != nil || b.Record.Version != 3 || !b.Record.IsRevoked(tablet.ID) {
		t.Fatalf("honest claim: %v", err)
	}
	if a, _ := bob.KT.Anchor("alice@a.test"); a.Version != 3 {
		t.Fatalf("anchor went back: %+v", a)
	}
}

// TestKTNewGeneration restores an office from a backup older than heads its
// witness accepted: the office refuses to publish behind the witness, and
// the operator starts a new generation of the log, which the witness and
// the clients accept (section 16.12).
func TestKTNewGeneration(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "w2.test", domain: "w2.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test", "w2.test"}},
		ktSpec{name: "b.test", domain: "b.test"},
	)
	ctx := context.Background()
	pol := func(domain string) kt.Policy {
		if domain != "a.test" {
			return kt.Policy{}
		}
		keys := map[string]dearpost.HybridPublicKey{"w.test": w.offices["w.test"].DomainKey(), "w2.test": w.offices["w2.test"].DomainKey()}
		return kt.Policy{Witnesses: kt.WitnessPolicy{Keys: keys, Quorum: kt.Majority(len(keys))}}
	}
	alice := w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", pol)
	carl := w.userAt("b.test", "carl@b.test", pol)
	addDevice(t, alice, w.clk.Now())
	w.epoch()
	w.epoch()
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := carl.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	backup := w.backup("a.test")
	w.epoch() // epoch 3, cosigned by both witnesses
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}

	// The office comes back from the backup, two epochs behind its
	// witnesses: it publishes nothing.
	if err := w.restart("a.test", backup, nil); err != nil {
		t.Fatal(err)
	}
	a := w.offices["a.test"]
	w.clk.Advance(time.Hour)
	if err := a.kt.closeEpoch(ctx); !errors.Is(err, errKTHeld) {
		t.Fatalf("published behind the witnesses: %v", err)
	}
	if m := a.KTMetrics(ctx); m["behind"] != 1 {
		t.Fatalf("metrics %v", m)
	}

	// A new generation must be the next one.
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 2 }); err == nil {
		t.Fatal("generation 2 started after generation 0")
	}
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	a = w.offices["a.test"]
	if m := w.meta("a.test"); m.Generation != 1 || m.Published != 0 {
		t.Fatalf("meta %+v", m)
	}
	// The setting starts a generation once: left set, it stops the next
	// start, which names it, rather than start another generation or
	// pass silently.
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err == nil || !strings.Contains(err.Error(), "remove -kt-new-generation") {
		t.Fatalf("restart with the setting left: %v", err)
	}
	if m := w.meta("a.test"); m.Generation != 1 || m.Published != 0 {
		t.Fatalf("meta after the refused start %+v", m)
	}
	if h := w.head("a.test", 0); h.Size != 1 {
		t.Fatalf("generation 1 starts with %d addresses", h.Size)
	}
	w.epoch("a.test")
	for _, n := range []string{"w.test", "w2.test"} {
		w.offices[n].kt.witness.wait()
	}
	var cs []dearpost.Cosignature
	dearpost.Unmarshal(w.head("a.test", 1).Cosigs, &cs)
	if len(cs) != 2 {
		t.Fatalf("epoch 1 of generation 1 has %d cosignatures", len(cs))
	}
	// Bob, who saw generation 0 up to epoch 3, accepts generation 1: it
	// starts after everything he saw. Alice's record is the same, but he
	// first looked her up hours before the generation started, so he
	// confirms her address once, as after a key change.
	if _, err := bob.Lookup(ctx, "alice@a.test"); !errors.Is(err, client.ErrRelinked) {
		t.Fatalf("lookup in generation 1: %v", err)
	}
	if err := bob.ConfirmAddress("alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("lookup in generation 1 after confirming: %v", err)
	}
	if _, err := alice.Monitor(ctx, kt.Owner{}); err != nil {
		t.Fatalf("monitor in generation 1: %v", err)
	}
	w.userAt("a.test", "carol@a.test", nil)
	w.epoch("a.test")
	if _, err := bob.Lookup(ctx, "carol@a.test"); err != nil {
		t.Fatalf("new address in generation 1: %v", err)
	}
	// Carl last saw Alice's version 2 in generation 0. Two more versions
	// later, the steps back the office builds from version 2 belong to
	// generation 1 and are not held against what Carl knew: he is only
	// asked to confirm Alice's address, which he first looked up hours
	// before the generation started.
	for i := 0; i < 2; i++ {
		addDevice(t, alice, w.clk.Now())
		w.epoch("a.test")
	}
	for _, n := range []string{"w.test", "w2.test"} {
		w.offices[n].kt.witness.wait()
	}
	if _, err := carl.Lookup(ctx, "alice@a.test"); !errors.Is(err, client.ErrRelinked) {
		t.Fatalf("lookup from a version of generation 0: %v", err)
	}
	if a, _ := carl.KT.Anchor("alice@a.test"); a.Version != 4 || a.Gen != 1 {
		t.Fatalf("carl's anchor %+v", a)
	}
}

// TestKTWitnessBadGeneration checks that a witness refuses a generation
// that claims to start before a head it accepted, and keeps the evidence.
func TestKTWitnessBadGeneration(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
	)
	ctx := context.Background()
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	w.epoch()
	start := w.clk.Now().Add(-90 * time.Minute) // before epoch 2
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	a := w.offices["a.test"]
	a.kt.genStart = start.Unix() // the descriptor now hides heads after start
	a.kt.descs = map[string]ktCachedDescriptor{}
	w.clk.Advance(time.Hour)
	if err := a.kt.closeEpoch(ctx); err != nil {
		t.Fatal(err)
	}
	evs, err := w.offices["w.test"].store.KTWitnessEvidenceOf(ctx, "a.test", 100)
	if err != nil || len(evs) != 1 {
		t.Fatalf("witness evidence: %v %d", err, len(evs))
	}
	var ev dearpost.KTEvidence
	if err := dearpost.Unmarshal(evs[0], &ev); err != nil || ev.Kind != dearpost.EvidenceBadGeneration {
		t.Fatalf("evidence %v %+v", err, ev.Kind)
	}
	w.verifyEvidence(ev)
	var cs []dearpost.Cosignature
	dearpost.Unmarshal(w.head("a.test", 1).Cosigs, &cs)
	if len(cs) != 0 {
		t.Fatal("bad generation cosigned")
	}
}

// TestKTLogLimits checks that the log never promises beyond the epochs it
// may assign, and that a refused change leaves nothing behind.
func TestKTLogLimits(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	a := w.offices["a.test"]
	a.store.KTSetAdmission(store.KTAdmission{
		Index:       func(address string) kt.Index { idx, _ := a.kt.indexOf(address); return idx },
		PerEpoch:    2,
		NewPerEpoch: 1,
		MaxWaiting:  kt.MaxPendingVersions,
		MaxChanges:  kt.MaxPendingChanges,
		MaxSelfAdds: kt.MaxPendingSelfAdds,
		Ahead:       2,
		FormerFor:   kt.HistoryWindow,
	})
	alice := w.userAt("a.test", "alice@a.test", nil) // epoch 1
	w.userAt("a.test", "bobby@a.test", nil)          // epoch 2
	// Every epoch the log may assign is full for new addresses: the name
	// is refused for now and stays free.
	d, _ := dearpost.NewDevice("carol@a.test", nil, w.clk.Now())
	c := w.clientFor("a.test", d, nil, false)
	_, err := c.Register(ctx, 10)
	var ae *client.APIError
	if !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeOfficeDown || ae.RetryAfter <= 0 {
		t.Fatalf("registration beyond the ceiling: %v", err)
	}
	if m := a.KTMetrics(ctx); m["log_full"] != 1 {
		t.Fatalf("metrics %v", m)
	}
	// Changes of existing addresses still find room: Alice's version 2
	// takes the second place of epoch 2.
	addDevice(t, alice, w.clk.Now())
	w.epoch()
	if _, err := c.Register(ctx, 10); err != nil {
		t.Fatalf("registration after the epoch: %v", err)
	}
	if a, _ := alice.KT.Anchor("alice@a.test"); a.Version != 2 || a.Promise == nil || a.Promise.Epoch > w.meta("a.test").Published+2 {
		t.Fatalf("anchor %+v", a)
	}
}

// TestKTRefusedWrite checks that a version that does not continue the log
// is refused before it is stored, reported, and repaired by a new
// generation (section 16.6).
func TestKTRefusedWrite(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	alice := w.userAt("a.test", "alice@a.test", nil)
	addDevice(t, alice, w.clk.Now())
	w.epoch()
	w.epoch()
	// The log lost Alice's latest version.
	execSQL(t, w.db("a.test"), `DELETE FROM kt_versions WHERE version = 2`)
	rec, err := alice.Lookup(ctx, "alice@a.test")
	if err == nil {
		t.Fatal("lookup answered from a damaged log")
	}
	raw, _, err := w.offices["a.test"].store.Record(ctx, "alice@a.test")
	if err != nil {
		t.Fatal(err)
	}
	if err := dearpost.Unmarshal(raw, &rec); err != nil {
		t.Fatal(err)
	}
	d2, _ := dearpost.NewDevice("alice@a.test", alice.Device.Identity, w.clk.Now())
	next, _ := dearpost.NewRecord(alice.Device.Identity, rec.Address, rec.Version+1, append(rec.Devices, d2.Cert), nil)
	var ae *client.APIError
	if err := alice.UpdateRecord(ctx, next); !errors.As(err, &ae) || ae.Code != dearpost.ErrCodeOfficeDown {
		t.Fatalf("write on a broken history: %v", err)
	}
	if _, v, _ := w.offices["a.test"].store.Record(ctx, "alice@a.test"); v != rec.Version {
		t.Fatalf("refused version stored: %d", v)
	}
	if m := w.offices["a.test"].KTMetrics(ctx); m["refused_writes"] != 1 {
		t.Fatalf("metrics %v", m)
	}
	// The repair: a new generation built from the stored records.
	if err := w.restart("a.test", "", func(c *Config) { c.KTNewGeneration = 1 }); err != nil {
		t.Fatal(err)
	}
	w.epoch()
	if err := alice.UpdateRecord(ctx, next); err != nil {
		t.Fatalf("write after the repair: %v", err)
	}
}

// TestKTUpdatesForWitnesses checks that updates are served only to the
// log's witnesses, within a budget of bytes.
func TestKTUpdatesForWitnesses(t *testing.T) {
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test"}},
		ktSpec{name: "b.test", domain: "b.test"},
	)
	ctx := context.Background()
	w.userAt("a.test", "alice@a.test", nil)
	w.epoch()
	get := func(from string) int {
		t.Helper()
		var u dearpost.KTUpdate
		status, _, err := w.offices[from].ktFetch(ctx, "a.test", http.MethodGet, "/v0/federation/kt/update/1", from, nil, ktMaxUpdateBody, &u)
		if err != nil {
			t.Fatal(err)
		}
		return status
	}
	if s := get("b.test"); s != http.StatusForbidden {
		t.Fatalf("update served to an office that is no witness: %d", s)
	}
	if s := get("w.test"); s != http.StatusOK {
		t.Fatalf("update not served to the witness: %d", s)
	}
	w.offices["a.test"].kt.updates = newByteBudget(100)
	if s := get("w.test"); s != http.StatusTooManyRequests {
		t.Fatalf("update served beyond the budget: %d", s)
	}
}

// TestKTHeadsLast checks that a range of heads carries the signed last head
// only while its signature is kept.
func TestKTHeadsLast(t *testing.T) {
	w := newKTWorld(t, ktSpec{name: "a.test", domain: "a.test"})
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		w.epoch()
	}
	w.prune("a.test", 4, ktKeepUpdates, 2)
	a := w.offices["a.test"]
	r, err := a.kt.headsResponse(ctx, 0, 1)
	if err != nil || r.Last != nil || len(r.Heads) != 2 {
		t.Fatalf("old range: %v %+v", err, r.Last)
	}
	r, err = a.kt.headsResponse(ctx, 1, 4)
	if err != nil || r.Last == nil || r.Last.Head.Epoch != 4 || r.Last.Verify(a.DomainKey()) != nil {
		t.Fatalf("latest range: %v", err)
	}
	if _, err := a.kt.headsResponse(ctx, 3, 5); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unpublished head: %v", err)
	}
}

// TestKTQuorumHead checks that proofs use the newest head with the
// cosignatures clients require.
func TestKTQuorumHead(t *testing.T) {
	var down atomic.Bool
	w := newKTWorld(t,
		ktSpec{name: "w.test", domain: "w.test", witnessFor: []string{"a.test"}},
		ktSpec{name: "w2.test", domain: "w2.test", witnessFor: []string{"a.test"}, wrap: func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if down.Load() && strings.HasPrefix(r.URL.Path, "/v0/federation/kt/cosign/") {
					rw.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				h.ServeHTTP(rw, r)
			})
		}},
		ktSpec{name: "a.test", domain: "a.test", witnesses: []string{"w.test", "w2.test"}},
		ktSpec{name: "b.test", domain: "b.test"},
	)
	ctx := context.Background()
	pol := func(domain string) kt.Policy {
		if domain != "a.test" {
			return kt.Policy{}
		}
		keys := map[string]dearpost.HybridPublicKey{"w.test": w.offices["w.test"].DomainKey(), "w2.test": w.offices["w2.test"].DomainKey()}
		return kt.Policy{Witnesses: kt.WitnessPolicy{Keys: keys, Quorum: kt.Majority(len(keys))}}
	}
	w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", pol)
	w.epoch()
	down.Store(true)
	w.epoch() // epoch 2: one cosignature of two
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatalf("lookup while a witness is away: %v", err)
	}
	if a, _ := bob.KT.Anchor("alice@a.test"); a.Epoch != 1 {
		t.Fatalf("proof not from the cosigned head: %+v", a)
	}
	down.Store(false)
	w.clk.Advance(time.Minute)
	w.offices["a.test"].kt.retryCosigs(ctx)
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	if sh := bob.KT.SeenHeads("a.test"); len(sh) != 1 || sh[0].Epoch != 2 {
		t.Fatalf("head after the retry: %+v", sh)
	}
}

// TestKTRelayedAsServed checks that an office relays the answer of another
// office byte for byte.
func TestKTRelayedAsServed(t *testing.T) {
	var origin, relayed atomic.Value // []byte
	record := func(path string, into *atomic.Value) func(http.Handler) http.Handler {
		return func(h http.Handler) http.Handler {
			return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if r.URL.Path != path {
					h.ServeHTTP(rw, r)
					return
				}
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, r)
				into.Store(bytes.Clone(rec.Body.Bytes()))
				for k, v := range rec.Header() {
					rw.Header()[k] = v
				}
				rw.WriteHeader(rec.Code)
				rw.Write(rec.Body.Bytes())
			})
		}
	}
	w := newKTWorld(t,
		ktSpec{name: "a.test", domain: "a.test", wrap: record("/v0/federation/address/alice@a.test", &origin)},
		ktSpec{name: "b.test", domain: "b.test", wrap: record("/v0/address/alice@a.test", &relayed)},
	)
	ctx := context.Background()
	w.userAt("a.test", "alice@a.test", nil)
	bob := w.userAt("b.test", "bob@b.test", nil)
	w.epoch()
	if _, err := bob.Lookup(ctx, "alice@a.test"); err != nil {
		t.Fatal(err)
	}
	o, _ := origin.Load().([]byte)
	r, _ := relayed.Load().([]byte)
	if len(o) == 0 || !bytes.Equal(o, r) {
		t.Fatal("the relayed answer differs from the origin's")
	}
}
