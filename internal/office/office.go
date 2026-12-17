// Package office implements a DearPost post office: addresses, keys and
// prekeys, a bounded envelope cache with direct pass, returns, and
// federation with other post offices over HTTPS.
package office

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/DearPost/postoffice/internal/store"
	"github.com/DearPost/protocol/go/dearpost"
)

// Registration modes.
const (
	RegistrationClosed = "closed" // no new addresses
	RegistrationOpen   = "open"   // anyone may register; for tests and private offices
)

// Config configures a post office.
type Config struct {
	Domains      []string // served domains; the first is the primary one
	APIBase      string   // public base URL of this office's API
	DataDir      string
	CacheBytes   int64
	Registration string
	ReservedFile string
	PushGateway  string
	Peers        map[string]string // domain -> base URL overrides for discovery
	HTTPClient   *http.Client
	Logger       *slog.Logger
	Now          func() time.Time

	DirectPassTimeout time.Duration
	SweepEvery        time.Duration
}

// Office is a running post office.
type Office struct {
	cfg      Config
	store    *store.Store
	key      *dearpost.SigningKey
	reserved *Reserved
	resolver *Resolver
	fed      *fedClient
	hub      *hub
	nonces   *nonceCache
	log      *slog.Logger
	pusher   Pusher

	sendLimit     *limiter
	lookupLimit   *limiter
	fedLimit      *limiter
	registerLimit *limiter
}

// Pusher wakes devices with an empty signal through the push gateway.
type Pusher interface {
	Wake(ctx context.Context, handles [][]byte)
}

type noPush struct{}

func (noPush) Wake(context.Context, [][]byte) {}

// New opens the office state in cfg.DataDir, creating the domain key on
// first start.
func New(cfg Config) (*Office, error) {
	if len(cfg.Domains) == 0 {
		return nil, errors.New("office: no domains")
	}
	for i, d := range cfg.Domains {
		cfg.Domains[i] = strings.ToLower(strings.TrimSpace(d))
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.CacheBytes <= 0 {
		cfg.CacheBytes = 5 << 30
	}
	if cfg.DirectPassTimeout <= 0 {
		cfg.DirectPassTimeout = 5 * time.Second
	}
	if cfg.SweepEvery <= 0 {
		cfg.SweepEvery = time.Minute
	}
	if cfg.Registration == "" {
		cfg.Registration = RegistrationClosed
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	key, err := loadOrCreateKey(filepath.Join(cfg.DataDir, "domain.key"))
	if err != nil {
		return nil, err
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "postoffice.db"))
	if err != nil {
		return nil, err
	}
	reserved, err := NewReserved(cfg.ReservedFile)
	if err != nil {
		st.Close()
		return nil, err
	}
	res := &Resolver{Client: cfg.HTTPClient, Overrides: cfg.Peers, CacheFor: time.Hour, Now: cfg.Now}
	o := &Office{
		cfg:      cfg,
		store:    st,
		key:      key,
		reserved: reserved,
		resolver: res,
		fed:      &fedClient{resolver: res, key: key, now: cfg.Now},
		hub:      newHub(),
		nonces:   newNonceCache(),
		log:      cfg.Logger,
		pusher:   noPush{},
		// Limits are far above what a person does; they stop scripts.
		sendLimit:     newLimiter(200, 100),
		lookupLimit:   newLimiter(300, 100),
		fedLimit:      newLimiter(20000, 2000),
		registerLimit: newLimiter(10, 5),
	}
	return o, nil
}

// SetPusher installs the push gateway client.
func (o *Office) SetPusher(p Pusher) { o.pusher = p }

// Close releases the office state.
func (o *Office) Close() error { return o.store.Close() }

// DomainKey returns the public domain key.
func (o *Office) DomainKey() dearpost.HybridPublicKey { return o.key.Public() }

func loadOrCreateKey(path string) (*dearpost.SigningKey, error) {
	seed, err := os.ReadFile(path)
	if err == nil {
		return dearpost.SigningKeyFromSeed(seed)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := dearpost.NewSigningKey()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, k.Seed(), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

func (o *Office) isLocal(domain string) bool { return slices.Contains(o.cfg.Domains, domain) }

// Descriptor returns the signed descriptor for one of the served domains.
func (o *Office) Descriptor(domain string) (dearpost.OfficeDescriptor, error) {
	if !o.isLocal(domain) {
		return dearpost.OfficeDescriptor{}, fmt.Errorf("office: %s is not served here", domain)
	}
	d := dearpost.OfficeDescriptor{
		V:           dearpost.Version,
		Domain:      domain,
		API:         o.cfg.APIBase,
		PushGateway: o.cfg.PushGateway,
		KT:          false,
		ValidUntil:  uint64(o.cfg.Now().Add(30 * 24 * time.Hour).Unix()),
	}
	err := d.Sign(o.key)
	return d, err
}

// ----- Records -----

func (o *Office) localRecord(ctx context.Context, address string) (dearpost.AddressRecord, error) {
	raw, _, err := o.store.Record(ctx, address)
	if err != nil {
		return dearpost.AddressRecord{}, err
	}
	var r dearpost.AddressRecord
	err = dearpost.Unmarshal(raw, &r)
	return r, err
}

// claimLocalPrekeys hands out one prekey per active device of a local address.
func (o *Office) claimLocalPrekeys(ctx context.Context, address string) (dearpost.PrekeyBundle, error) {
	rec, err := o.localRecord(ctx, address)
	if err != nil {
		return dearpost.PrekeyBundle{}, err
	}
	b := dearpost.PrekeyBundle{Record: rec}
	now := o.cfg.Now()
	var low []string
	for _, d := range rec.ActiveDevices(now) {
		raw, err := o.store.ClaimPrekey(ctx, d.DeviceID, now)
		if errors.Is(err, store.ErrNotFound) {
			continue // device has no prekey; the sender cannot reach it now
		}
		if err != nil {
			return dearpost.PrekeyBundle{}, err
		}
		var p dearpost.Prekey
		if err := dearpost.Unmarshal(raw, &p); err != nil {
			return dearpost.PrekeyBundle{}, err
		}
		b.Prekeys = append(b.Prekeys, p)
		if n, _ := o.store.OneTimeCount(ctx, d.DeviceID); n < 20 {
			low = append(low, string(d.DeviceID))
		}
	}
	if len(low) > 0 {
		o.hub.wakeAddress(address) // connected devices check their stock
	}
	if len(b.Prekeys) == 0 {
		return b, store.ErrNotFound
	}
	return b, nil
}

// ----- Delivery -----

// Delivery outcomes.
var (
	errNoAddress = errors.New("no such address")
	errCacheFull = errors.New("cache full")
)

// deliverLocal takes an envelope for one of our addresses (PROTOCOL.md,
// section 8.2): direct pass to a connected device, otherwise the cache.
func (o *Office) deliverLocal(ctx context.Context, env dearpost.Envelope, from string) error {
	rec, err := o.localRecord(ctx, env.To)
	if errors.Is(err, store.ErrNotFound) {
		return errNoAddress
	}
	if err != nil {
		return err
	}
	blocked, err := o.store.IsBlocked(ctx, env.To, dearpost.AddressHash(from))
	if err != nil {
		return err
	}
	if blocked {
		return nil // discarded silently, no return
	}
	item := dearpost.InboxItem{Kind: dearpost.ItemEnvelope, Envelope: &env}
	if o.hub.passDirect(env.To, item, o.cfg.DirectPassTimeout) {
		return nil
	}
	return o.storeItem(ctx, rec, item, from)
}

func (o *Office) storeItem(ctx context.Context, rec dearpost.AddressRecord, item dearpost.InboxItem, from string) error {
	now := o.cfg.Now()
	var devices [][]byte
	for _, d := range rec.ActiveDevices(now) {
		devices = append(devices, d.DeviceID)
	}
	if len(devices) == 0 {
		return errNoAddress
	}
	var data []byte
	var err error
	if item.Envelope != nil {
		data, err = dearpost.Marshal(item.Envelope)
	} else {
		data, err = dearpost.Marshal(item.Return)
	}
	if err != nil {
		return err
	}
	_, fromDomain := dearpost.SplitAddress(from)
	q := store.Quota{Total: o.cfg.CacheBytes, SenderShare: o.cfg.CacheBytes / 20}
	if !o.isLocal(fromDomain) {
		q.DomainShare = o.cfg.CacheBytes / 4
		q.SenderDomain = fromDomain
	}
	if item.Kind == dearpost.ItemReturn {
		q = store.Quota{Total: o.cfg.CacheBytes} // tiny, never refused for fairness
	}
	err = o.store.PutItem(ctx, store.Item{
		Kind:    item.Kind,
		ID:      item.ID(),
		Address: rec.Address,
		Sender:  from,
		Size:    int64(len(data)),
		Expires: now.Add(dearpost.EnvelopeTTL).Unix(),
		Data:    data,
	}, devices, q)
	if errors.Is(err, store.ErrCacheFull) {
		return errCacheFull
	}
	if err != nil {
		return err
	}
	o.hub.wakeAddress(rec.Address)
	if handles, err := o.store.PushHandles(ctx, devices); err == nil && len(handles) > 0 {
		go o.pusher.Wake(context.WithoutCancel(ctx), handles)
	}
	return nil
}

// deliverReturn gives a return notice to the devices of a local sender.
func (o *Office) deliverReturn(ctx context.Context, sender string, rn dearpost.ReturnNotice) error {
	rec, err := o.localRecord(ctx, sender)
	if errors.Is(err, store.ErrNotFound) {
		return nil // sender address is gone; nothing to do
	}
	if err != nil {
		return err
	}
	return o.storeItem(ctx, rec, dearpost.InboxItem{Kind: dearpost.ItemReturn, Return: &rn}, "")
}

// Sweep deletes expired items and sends returns for envelopes nobody
// picked up. It runs periodically; tests call it directly.
func (o *Office) Sweep(ctx context.Context) {
	now := o.cfg.Now()
	unpicked, err := o.store.Expired(ctx, now)
	if err != nil {
		o.log.Error("sweep", "err", err)
		return
	}
	for _, it := range unpicked {
		if it.Sender == "" {
			continue
		}
		rn := dearpost.ReturnNotice{EnvelopeID: it.ID, Reason: dearpost.ReturnExpired}
		_, domain := dearpost.SplitAddress(it.Sender)
		if o.isLocal(domain) {
			if err := o.deliverReturn(ctx, it.Sender, rn); err != nil {
				o.log.Warn("local return", "err", err)
			}
			continue
		}
		if err := o.store.QueueReturn(ctx, store.OutboundReturn{EnvelopeID: it.ID, Sender: it.Sender, Reason: rn.Reason}, now, 24*time.Hour); err != nil {
			o.log.Warn("queue return", "err", err)
		}
	}
	due, err := o.store.DueReturns(ctx, now)
	if err != nil {
		o.log.Warn("due returns", "err", err)
	}
	for _, r := range due {
		_, domain := dearpost.SplitAddress(r.Sender)
		body := dearpost.MustMarshal(dearpost.FederatedReturn{
			Return: dearpost.ReturnNotice{EnvelopeID: r.EnvelopeID, Reason: r.Reason},
			To:     r.Sender,
		})
		resp, _, err := o.fed.do(ctx, domain, http.MethodPost, "/v0/federation/returns", o.cfg.Domains[0], body)
		if err == nil && resp.StatusCode/100 == 2 {
			o.store.ReturnSent(ctx, r.EnvelopeID)
			continue
		}
		if errors.Is(err, ErrNoOffice) || (resp != nil && resp.StatusCode/100 == 4) {
			o.store.ReturnSent(ctx, r.EnvelopeID) // cannot be delivered; drop
			continue
		}
		o.store.ReturnFailed(ctx, r.EnvelopeID, r.Attempts, now)
	}
	if err := o.store.PruneHistory(ctx, now.Add(-30*24*time.Hour)); err != nil {
		o.log.Warn("prune history", "err", err)
	}
	o.nonces.cleanup(now)
	for _, l := range []*limiter{o.sendLimit, o.lookupLimit, o.fedLimit, o.registerLimit} {
		l.cleanup(now)
	}
}

// Run sweeps until ctx is done.
func (o *Office) Run(ctx context.Context) {
	t := time.NewTicker(o.cfg.SweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			o.Sweep(ctx)
		}
	}
}
