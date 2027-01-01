package pushgw

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/DearPost/protocol/go/client"
	"github.com/DearPost/protocol/go/dearpost"
)

// How often the gateway asks for the directory: a post office taken off the
// list loses its notices within about this time.
const (
	directoryEvery = time.Hour
	// directoryTimeout bounds one fetch, and so how long the first start
	// of a gateway waits for the directory.
	directoryTimeout = 15 * time.Second
)

// Directory is the post office directory (PROTOCOL.md, section 15) as a
// gateway goes by it: only a post office it lists can show a person a notice
// (section 11.5). A notice appears in the name of the app, so who can cause
// one is the choice of those who sign the directory, not of the post office.
//
// It holds the newest directory whose signatures verified, in memory and in
// a file, and goes by it until a newer one replaces it, also if nobody has
// confirmed it for long, after its validity ended or while it cannot be
// fetched: a signature that comes late must not cost people the warning
// that somebody takes their address.
type Directory struct {
	keeper client.DirectoryKeeper
	file   string
	log    *slog.Logger
	logged time.Time // the last failed fetch that was logged
}

// DirectoryConfig configures a Directory.
type DirectoryConfig struct {
	// URL is where the directory is fetched.
	URL string
	// Keys are the public directory keys, of which two must have signed.
	Keys []dearpost.HybridPublicKey
	// File is where the newest directory is kept across restarts.
	File   string
	HTTP   *http.Client // default client.DefaultHTTP()
	Now    func() time.Time
	Logger *slog.Logger
}

// OpenDirectory reads the directory kept in cfg.File. If there is none, on
// the first start, it fetches one, so that the gateway's first signals can
// show notices already. A directory that cannot be read or fetched is no
// error: until there is one, no post office shows notices.
func OpenDirectory(ctx context.Context, cfg DirectoryConfig) (*Directory, error) {
	if cfg.URL == "" || cfg.File == "" {
		return nil, errors.New("pushgw: the directory needs a URL and a file to keep it in")
	}
	if len(cfg.Keys) < dearpost.DirectorySigners {
		return nil, errors.New("pushgw: too few directory keys for any directory to count")
	}
	d := &Directory{
		keeper: client.DirectoryKeeper{Keys: cfg.Keys, URL: cfg.URL, HTTP: cfg.HTTP, Now: cfg.Now, Every: directoryEvery},
		file:   cfg.File,
		log:    cfg.Logger,
	}
	if d.log == nil {
		d.log = slog.Default()
	}
	if d.keeper.Now == nil {
		d.keeper.Now = time.Now
	}
	if d.keeper.HTTP == nil {
		d.keeper.HTTP = client.DefaultHTTP()
	}
	data, err := os.ReadFile(d.file)
	if err == nil {
		err = d.keeper.Load(client.DirectoryState{Copy: data}, nil)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		d.log.Error("the post office directory kept on disk cannot be used; it is fetched again", "file", d.file, "err", err)
	}
	if d.keeper.Current() == nil {
		d.refresh(ctx)
	}
	return d, nil
}

// lists reports whether the directory lists a post office with this domain
// key. The key counts, not the name: a domain hosted for its owner (section
// 5.3) is signed for with the key of the post office that hosts it, and
// whoever takes over a listed name without its key is not that post office.
// Nothing is listed without a directory.
func (d *Directory) lists(key dearpost.HybridPublicKey) bool {
	if d == nil {
		return false
	}
	cur := d.keeper.Current()
	if cur == nil {
		return false
	}
	fp := key.Fingerprint()
	return slices.ContainsFunc(cur.Offices, func(o dearpost.DirectoryOffice) bool {
		return bytes.Equal(o.DomainKeyFingerprint, fp)
	})
}

// run looks at the directory until ctx is done.
func (d *Directory) run(ctx context.Context) {
	due := time.NewTicker(time.Minute)
	defer due.Stop()
	for {
		d.refresh(ctx)
		select {
		case <-ctx.Done():
			return
		case <-due.C:
		}
	}
}

// refresh fetches the directory if a look at it is due: an hour after the
// last one or, while the gateway has none, a minute after a failed one.
func (d *Directory) refresh(ctx context.Context) {
	held := d.keeper.Current()
	fetch := d.keeper.Refresh
	if held == nil {
		fetch = d.keeper.RefreshForRegistration
	}
	fctx, cancel := context.WithTimeout(ctx, directoryTimeout)
	defer cancel()
	err := fetch(fctx)
	if ctx.Err() != nil {
		return
	}
	now := d.keeper.Now()
	if err != nil && (d.logged.IsZero() || now.Before(d.logged) || now.Sub(d.logged) >= directoryEvery) {
		d.logged = now
		if held == nil {
			d.log.Error("the post office directory cannot be fetched; until then no post office can show a notice", "err", err)
		} else {
			d.log.Warn("the post office directory cannot be fetched; the gateway goes by the one it has", "issued", issuedOf(held), "err", err)
		}
	}
	got := d.keeper.Current()
	if got == held {
		return
	}
	d.logged = time.Time{}
	d.log.Info("post office directory", "issued", issuedOf(got), "offices", len(got.Offices))
	if err := writeFile(d.file, got.Answer()); err != nil {
		d.log.Error("the post office directory cannot be kept on disk; check that the -data directory is writable. After a restart the gateway has to fetch it again", "err", err)
	}
}

func issuedOf(d *dearpost.ConfirmedDirectory) string {
	return time.Unix(int64(d.Issued), 0).UTC().Format(time.RFC3339)
}

// writeFile replaces a file at once, so that a crash leaves the old one or
// the new one.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
