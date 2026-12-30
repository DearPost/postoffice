package watch

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/conformance"
	"github.com/DearPost/protocol/go/dearpost"
	"github.com/DearPost/protocol/go/kt"
)

const (
	// The one-time prekeys of a standing address: a letter in ten minutes
	// takes six an hour, and what is left is topped up before each letter.
	prekeysFull = 20
	prekeysLow  = 10
	// arriveIn is how long a letter may take.
	arriveIn = time.Minute
)

// box is one standing address with its device: an address of the operator
// that no person uses.
type box struct {
	Address string `json:"address"`
	// Identity and Device are the seeds of the keys, Cert the certificate
	// of the device. Prekeys are not kept: after a restart the device
	// replaces its stock.
	Identity []byte `json:"identity"`
	Device   []byte `json:"device"`
	Cert     []byte `json:"cert"`
	// Registered is set once the post office has the address.
	Registered bool `json:"registered"`
	// Held are the acceptances from the other address: with them a letter
	// is a reply and takes nothing from the budget of first letters.
	Held []dearpost.Acceptance `json:"held,omitempty"`

	server string
	c      *client.Client
	sent   *dearpost.Envelope // sealed, and not taken yet
	body   string             // of the letter on its way to the other one
	asked  time.Time          // when the address was last looked up
}

type letterbox struct {
	path  string
	mu    sync.Mutex // one exchange at a time
	boxes []*box
}

// of returns the standing address on a server.
func (l *letterbox) of(server string) *box {
	for _, b := range l.boxes {
		if b.server == server && b.Registered {
			return b
		}
	}
	return nil
}

// openLetterbox reads the standing addresses. Before `dearpost-watch
// register` there are none, and nothing of theirs is checked.
func openLetterbox(cfg *Config) (*letterbox, error) {
	l := &letterbox{path: cfg.Letters}
	data, err := os.ReadFile(cfg.Letters)
	if errors.Is(err, fs.ErrNotExist) {
		return l, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &l.boxes); err != nil {
		return nil, fmt.Errorf("%s: %w", cfg.Letters, err)
	}
	for _, b := range l.boxes {
		if err := b.open(cfg); err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.Letters, err)
		}
	}
	return l, nil
}

func (b *box) open(cfg *Config) error {
	identity, err := dearpost.SigningKeyFromSeed(b.Identity)
	if err != nil {
		return err
	}
	device, err := dearpost.SigningKeyFromSeed(b.Device)
	if err != nil {
		return err
	}
	var cert dearpost.DeviceCertificate
	if err := dearpost.Unmarshal(b.Cert, &cert); err != nil {
		return err
	}
	s, err := serverOf(cfg, b.Address)
	if err != nil {
		return err
	}
	b.server = s.Name
	b.c = client.New(s.API, dearpost.RestoreDevice(identity, device, cert))
	return nil
}

func serverOf(cfg *Config, address string) (Server, error) {
	_, domain := dearpost.SplitAddress(address)
	for _, s := range cfg.Servers {
		if slices.Contains(s.Domains, domain) {
			return s, nil
		}
	}
	return Server{}, fmt.Errorf("none of the servers has the domain %s", domain)
}

func (l *letterbox) save() error {
	data, err := json.MarshalIndent(l.boxes, "", " ")
	if err != nil {
		return err
	}
	return saveFile(l.path, data, 0o600)
}

// currentDirectory is the directory the watcher holds, for the clients.
type currentDirectory struct{ d *directory }

func (c currentDirectory) Office(domain string) (kt.DirectoryOffice, bool) {
	return kt.DirectoryOf(c.d.get()).Office(domain)
}

// use gives the clients of the standing addresses what the watcher has.
func (w *Watcher) use(l *letterbox) {
	for i, b := range l.boxes {
		w.equip(b)
		if err := b.c.LoadKT(filepath.Join(w.cfg.StateDir, fmt.Sprintf("log-%d", i))); err != nil {
			w.log.Error("what is known of a key transparency log cannot be read; it is learnt anew", "err", err)
		}
	}
}

func (w *Watcher) equip(b *box) {
	b.c.HTTP, b.c.Now, b.c.Resolver, b.c.Directory = w.http, func() time.Time { return w.now() }, w.resolver, currentDirectory{&w.dir}
}

// Register creates a standing address for each grant and keeps its keys. It
// can be run again: an address it has already is left as it is.
func Register(ctx context.Context, cfg *Config, w *Watcher, grants []conformance.Grant, out io.Writer) error {
	l := w.letters
	for _, g := range grants {
		s, err := serverOf(cfg, g.Address)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(l.boxes, func(b *box) bool { return b.Address == g.Address })
		if i < 0 {
			if slices.ContainsFunc(l.boxes, func(b *box) bool { return b.server == s.Name && b.Registered }) {
				return fmt.Errorf("%s has a standing address already", s.Name)
			}
			identity, err := dearpost.NewSigningKey()
			if err != nil {
				return err
			}
			d, err := dearpost.NewDevice(g.Address, identity, w.now())
			if err != nil {
				return err
			}
			b := &box{Address: g.Address, Identity: identity.Seed(), Device: d.Key.Seed(), Cert: dearpost.MustMarshal(d.Cert)}
			if err := b.open(cfg); err != nil {
				return err
			}
			b.c.Device = d
			l.boxes = append(l.boxes, b)
			i = len(l.boxes) - 1
			// Kept before the post office hears of it: a lost answer then
			// loses nothing.
			if err := l.save(); err != nil {
				return err
			}
		}
		b := l.boxes[i]
		if b.Registered {
			fmt.Fprintf(out, "%s: has it already\n", s.Name)
			continue
		}
		w.equip(b)
		if _, err := b.c.RegisterWith(ctx, client.RegisterOptions{Prekeys: dearpost.MaxFirstPrekeys, Grant: g.Code}); err != nil {
			return fmt.Errorf("%s: %w", s.Name, err)
		}
		b.Cert, b.Registered = dearpost.MustMarshal(b.c.Device.Cert), true
		if err := l.save(); err != nil {
			return err
		}
		// Nobody writes ordinary email to it.
		if _, err := b.c.PutSettings(ctx, false, "en", 1); err != nil {
			fmt.Fprintf(out, "%s: ordinary email is not switched off: %v\n", s.Name, err)
		}
		fmt.Fprintf(out, "%s: registered\n", s.Name)
	}
	return nil
}

// lookupEvery is how often an address is asked for while all is well: with
// its keys and its proof the answer is the largest of all, 30 KB. The
// description of the post office shows every round that it works.
const lookupEvery = 5 * time.Minute

// due reports whether to ask now: every round once something is wrong.
func (b *box) due(now time.Time, unsettled bool) bool {
	if since := now.Sub(b.asked); !unsettled && since >= 0 && since < lookupEvery-30*time.Second {
		return false
	}
	b.asked = now
	return true
}

// lookup asks the post office for the standing address with its proof,
// which has the newest head of the log. It returns the check that the
// answer speaks about, and what is wrong.
func (b *box) lookup(ctx context.Context, now time.Time, maxAge time.Duration, log string) (string, string, error) {
	_, err := b.c.Lookup(ctx, b.Address)
	switch {
	case errors.Is(err, kt.ErrWitnesses):
		return checkLog, seenNoWitness(log), nil
	case err != nil && strings.Contains(err.Error(), "head is too old"):
		return checkLog, seenHeadAge(log, max(kt.MaxHeadAge, b.headAge(now, log))), nil
	case err != nil:
		return checkLookup, strings.ReplaceAll(plainError(err), b.Address, probeAddress), err
	}
	if age := b.headAge(now, log); age > maxAge {
		return checkLog, seenHeadAge(log, age), nil
	}
	return checkLookup, "", nil
}

func (b *box) headAge(now time.Time, log string) time.Duration {
	for _, h := range b.c.KT.SeenHeads(log) {
		return now.Sub(time.Unix(int64(h.Time), 0))
	}
	return 0
}

// checkLetters sends a letter from each standing address to the other,
// waits for it, opens it and acknowledges it, so that nothing stays.
func (w *Watcher) checkLetters(ctx context.Context, _ time.Time) []Result {
	l := w.letters
	l.mu.Lock()
	defer l.mu.Unlock()
	var boxes []*box
	for _, s := range w.cfg.Servers {
		if b := l.of(s.Name); b != nil {
			boxes = append(boxes, b)
		}
	}
	if len(boxes) != 2 {
		return nil
	}
	before := heldBytes(boxes)
	var out []Result
	for i, from := range boxes {
		to := boxes[1-i]
		r := Result{Check: checkLetters, Server: to.server, Rare: true}
		if err := exchange(ctx, from, to); err != nil {
			what := plainError(err)
			if errors.Is(err, errLost) {
				what = seenLost
			}
			for _, b := range boxes {
				what = strings.ReplaceAll(what, b.Address, probeAddress)
			}
			r.Outcome, r.Detail = Fail, seenLeg(from.server, what)
		}
		out = append(out, r)
	}
	if heldBytes(boxes) != before {
		if err := l.save(); err != nil {
			w.log.Warn("the standing addresses cannot be saved", "err", err)
		}
	}
	return out
}

func heldBytes(boxes []*box) string {
	s := ""
	for _, b := range boxes {
		s += string(dearpost.MustMarshal(b.Held))
	}
	return s
}

var errLost = errors.New("the letter did not arrive")

// exchange brings one letter from one standing address to the other.
func exchange(ctx context.Context, from, to *box) error {
	if err := to.c.MaintainPrekeys(ctx, prekeysFull, prekeysLow); err != nil {
		return err
	}
	if from.sent != nil {
		// A letter the post office did not take goes again as it was
		// sealed: sealing it anew would take another prekey.
		if err := from.c.Post(ctx, *from.sent, from.Held...); err != nil {
			if refusedForGood(err) {
				from.sent = nil
			}
			return err
		}
	} else {
		from.body = "watch " + rand.Text()
		env, err := from.c.Send(ctx, to.Address, from.body, client.SendOptions{Acceptances: from.Held})
		if err != nil {
			if env.To != "" && !refusedForGood(err) {
				from.sent = &env
			}
			if errors.Is(err, client.ErrRelinked) || errors.Is(err, client.ErrDevicesChanged) {
				// Reported once: nobody else confirms the address, and it
				// would fail for good.
				err = errors.Join(err, from.c.ConfirmAddress(to.Address))
			}
			return err
		}
	}
	from.sent = nil
	for wait, until := time.Second, time.Now().Add(arriveIn); ; wait = min(2*wait, 10*time.Second) {
		found, err := to.collect(ctx, from)
		if found || err != nil {
			return err
		}
		if time.Now().Add(wait).After(until) {
			return errLost
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// refusedForGood reports whether the same envelope will never be taken.
func refusedForGood(err error) bool {
	var api *client.APIError
	return errors.As(err, &api) && api.Status >= 400 && api.Status < 500 && api.Status != 429 && api.Status != 408
}

// collect takes everything that waits for the address and reports whether
// the letter is there.
func (b *box) collect(ctx context.Context, from *box) (bool, error) {
	found := false
	for {
		items, more, err := b.c.InboxPage(ctx)
		if err != nil {
			return false, err
		}
		for _, it := range items {
			if it.Envelope == nil {
				continue
			}
			sl, held, err := b.c.OpenLetter(it, b.Held)
			if err != nil {
				continue // sealed before a restart, or nothing of ours
			}
			b.Held = held
			found = found || sl.Letter.From == from.Address && sl.Letter.Body == from.body
		}
		if len(items) > 0 {
			if err := b.c.Ack(ctx, items...); err != nil {
				return false, err
			}
		}
		if !more || len(items) == 0 {
			return found, nil
		}
	}
}
