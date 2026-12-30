// Package watch is the watcher of post offices: it looks at one or more
// servers from outside and at its own server from inside, about every
// minute, and writes to the owner when something stays wrong
// (docs/watch.md). It keeps nothing about people and no statistics but the
// counters of the current week.
//
// Two watchers on two servers look at each other. One of them writes the
// letters (Config.Mail); the other hands over what it finds
// (Config.Serve), which the first one fetches (Config.Peer).
package watch

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/DearPost/protocol/go/dearpost"
)

// Duration is a time.Duration written as "10m" in the configuration.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Config is the configuration of one watcher, a JSON file.
type Config struct {
	Server   string `json:"server"`    // the name of this server, one of Servers
	StateDir string `json:"state_dir"` // what the watcher keeps between restarts
	TimeZone string `json:"time_zone"` // of the times in letters

	Every   Duration `json:"every"`   // between two rounds; default a minute
	Outside []string `json:"outside"` // https URLs of independent hosts: whether this server has a network, and the right time

	Directory Directory `json:"directory"`
	Servers   []Server  `json:"servers"`
	Inside    *Inside   `json:"inside"` // what to look at on this server
	Facts     *Facts    `json:"facts"`  // for `dearpost-watch facts`
	Limits    Limits    `json:"limits"`

	// Letters is the file with the standing addresses (`dearpost-watch
	// register`): with them the watcher asks for an address with its proof,
	// and, with SendLetters, sends a letter each way every LettersEvery.
	Letters      string   `json:"letters"`
	SendLetters  bool     `json:"send_letters"`
	LettersEvery Duration `json:"letters_every"`

	// Review, if set, looks at the post offices of others in the
	// directory once a day.
	Review *Review `json:"review"`

	Peer  *Peer  `json:"peer"`
	Serve *Serve `json:"serve"`
	Mail  *Mail  `json:"mail"`
}

// Server is one server as the world sees it.
type Server struct {
	Name    string   `json:"name"`    // in letters
	Sites   []string `json:"sites"`   // https URLs that answer with 2xx or 3xx
	Domains []string `json:"domains"` // of its post office
	API     string   `json:"api"`     // base URL of its post office's API
	Log     string   `json:"log"`     // name of its key transparency log
	Mail    []string `json:"mail"`    // domains whose MX takes old email
	// Push is the origin of its push gateway, PushKey the SHA-256 of the
	// gateway's signing key in hex, as apps pin it.
	Push    string `json:"push"`
	PushKey string `json:"push_key"`
}

// Directory says where the signed directory of post offices is.
type Directory struct {
	URL    string   `json:"url"`
	Server string   `json:"server"` // the server that serves it
	Keys   string   `json:"keys"`   // file with the directory keys, "name key" on each line
	MaxAge Duration `json:"max_age"`
}

// Inside is what the watcher looks at on its own server.
type Inside struct {
	Disks      []string `json:"disks"`      // a path on each file system
	Metrics    string   `json:"metrics"`    // the office's -metrics-listen: unix:/path or host:port
	Web        string   `json:"web"`        // where nginx shows its stub_status to this server only
	Facts      string   `json:"facts"`      // the file `dearpost-watch facts` writes
	Containers []string `json:"containers"` // that must run
	Queue      bool     `json:"queue"`      // look at the Postfix queue
	Backup     bool     `json:"backup"`     // look at the age of the last backup
}

// Facts is what the helper that runs as root finds out for the watcher.
type Facts struct {
	File         string   `json:"file"`       // where it writes
	Docker       string   `json:"docker"`     // the socket of Docker
	Containers   []string `json:"containers"` // whose state it asks
	Postqueue    string   `json:"postqueue"`  // the program; empty: no Postfix here
	QueueDomains []string `json:"queue_domains"`
	Backup       string   `json:"backup"` // a file the backup touches when it is done
	// PushGateway is the container of a push gateway, whose log tells how
	// many signals Apple and Google took.
	PushGateway string `json:"push_gateway"`
	// Firewall is the program nft, if the table inet dearpost limits what
	// one network may open. WebRefusals is a socket to which nginx tells
	// what it refuses, and WebGroup the group nginx runs in.
	Firewall    string `json:"firewall"`
	WebRefusals string `json:"web_refusals"`
	WebGroup    string `json:"web_group"`
}

// Limits are the figures from which something counts as wrong.
type Limits struct {
	CertificateDays int      `json:"certificate_days"`
	HeadAge         Duration `json:"head_age"` // of the key transparency log
	DiskPercent     int      `json:"disk_percent"`
	DiskFullPercent int      `json:"disk_full_percent"` // certain: not waited for
	MemoryPercent   int      `json:"memory_percent"`    // available
	ClockOffset     Duration `json:"clock_offset"`
	Errors          int      `json:"errors"`         // 5xx answers in five rounds, and
	ErrorsPercent   int      `json:"errors_percent"` // their share of all answers
	CachePercent    int      `json:"cache_percent"`
	// Streams is how many open apps the server is meant to carry, which only
	// its operator can know (docs/deploy.md); 0: they are not counted.
	Streams        int `json:"streams"`
	StreamsPercent int `json:"streams_percent"`
	// Connections is how many nginx holds at most: its workers times
	// worker_connections; 0: they are not counted.
	Connections int `json:"connections"`
	// CeilingPercent is from where the use of connections, of a container's
	// memory and of the database writer counts as near the end.
	CeilingPercent int      `json:"ceiling_percent"`
	Refusals       int      `json:"refusals"` // by one limit in ten minutes
	Writer         Duration `json:"writer"`   // the database writer's 99.9th percentile over an hour: on a quiet office its slowest write
	Returns        Duration `json:"returns"`  // the oldest return that waits
	Queue          int      `json:"queue"`    // messages in the Postfix queue
	QueueAge       Duration `json:"queue_age"`
	BackupAge      Duration `json:"backup_age"`
}

func defaultLimits() Limits {
	const h = Duration(time.Hour)
	return Limits{
		CertificateDays: 14, HeadAge: Duration(75 * time.Minute),
		DiskPercent: 85, DiskFullPercent: 95, MemoryPercent: 6, ClockOffset: Duration(30 * time.Second),
		Errors: 20, ErrorsPercent: 10, CachePercent: 70, StreamsPercent: 70, CeilingPercent: 70, Refusals: 20, Writer: Duration(5 * time.Second), Returns: 48 * h,
		Queue: 200, QueueAge: h, BackupAge: 48 * h,
	}
}

// Review looks at the post offices of others in the signed directory. It
// only reads and tells the owner: a person decides what follows.
type Review struct {
	// Skip are domains whose post offices are never looked at. Those of
	// Servers never are.
	Skip []string `json:"skip"`
}

// Peer is the other watcher, whose findings this one fetches.
type Peer struct {
	Name   string `json:"name"`   // the server it runs on
	URL    string `json:"url"`    // origin; the path follows from the secret
	Secret string `json:"secret"` // file with the secret both watchers know
}

// Serve hands this watcher's findings to the other one.
type Serve struct {
	Listen string `json:"listen"`
	Secret string `json:"secret"`
	Peer   string `json:"peer"` // the server of the watcher that fetches them
}

// Mail makes this watcher the one that writes.
type Mail struct {
	Addresses string `json:"addresses"` // file: {"from": "...", "to": ["..."]}
	Sendmail  string `json:"sendmail"`  // default /usr/sbin/sendmail
	Weekly    Weekly `json:"weekly"`
}

// Weekly says when the letter goes that shows the watcher is alive.
type Weekly struct {
	Day  string `json:"day"`  // default monday
	Time string `json:"time"` // default 09:00
}

// Load reads a configuration file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// Parse reads and checks a configuration.
func Parse(data []byte) (*Config, error) {
	c := &Config{
		Every: Duration(time.Minute), LettersEvery: Duration(10 * time.Minute), TimeZone: "UTC",
		Directory: Directory{MaxAge: Duration(14 * 24 * time.Hour)}, Limits: defaultLimits(),
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, err
	}
	return c, c.check()
}

func (c *Config) check() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.StateDir == "" {
		bad("state_dir is missing")
	}
	if _, err := time.LoadLocation(c.TimeZone); err != nil {
		bad("time_zone: %w", err)
	}
	if c.Every < Duration(20*time.Second) || c.LettersEvery < Duration(6*time.Minute) {
		bad("every is at least 20s, letters_every at least 6m: more often would use up the one-time prekeys")
	}
	if len(c.Outside) < 2 {
		bad("outside needs at least two independent hosts: without them a broken network of this server looks like a broken server")
	}
	for _, u := range c.Outside {
		if !isHTTPS(u) {
			bad("outside: %q is not an https URL", u)
		}
	}
	names := map[string]bool{}
	for i := range c.Servers {
		s := &c.Servers[i]
		if s.Name == "" || names[s.Name] {
			bad("servers: each needs a name of its own")
		}
		names[s.Name] = true
		if len(s.Sites) == 0 {
			bad("%s: sites is empty", s.Name)
		}
		for _, u := range append(slices.Clone(s.Sites), s.API, s.Push) {
			if u != "" && !isHTTPS(u) {
				bad("%s: %q is not an https URL", s.Name, u)
			}
		}
		if s.API = strings.TrimRight(s.API, "/"); len(s.Domains) > 0 && (s.API == "" || s.Log == "") {
			bad("%s: domains need api and log", s.Name)
		}
		for _, d := range slices.Concat(s.Domains, s.Mail) {
			if n, err := dearpost.NormalizeDomain(d); err != nil || n != d {
				bad("%s: %q is not a domain", s.Name, d)
			}
		}
	}
	if !names[c.Server] {
		bad("server: %q is none of servers", c.Server)
	}
	if d := c.Directory; d.URL != "" && (!names[d.Server] || d.Keys == "" || !isHTTPS(d.URL)) {
		bad("directory needs an https url, server and keys")
	}
	if c.SendLetters && c.Letters == "" {
		bad("send_letters needs letters")
	}
	if c.Peer != nil && (!names[c.Peer.Name] || c.Peer.Name == c.Server || !isHTTPS(c.Peer.URL) || c.Peer.Secret == "") {
		bad("peer needs the name of another server, an https url and secret")
	}
	if c.Serve != nil && (!names[c.Serve.Peer] || c.Serve.Peer == c.Server || c.Serve.Listen == "" || c.Serve.Secret == "") {
		bad("serve needs listen, secret and peer, the name of another server")
	}
	if c.Facts != nil && c.Facts.WebRefusals != "" && c.Facts.WebGroup == "" {
		bad("facts: web_refusals needs web_group")
	}
	if c.Mail != nil {
		if c.Mail.Addresses == "" {
			bad("mail needs addresses")
		}
		if c.Mail.Sendmail == "" {
			c.Mail.Sendmail = "/usr/sbin/sendmail"
		}
		if c.Mail.Weekly.Day == "" {
			c.Mail.Weekly.Day = "monday"
		}
		if c.Mail.Weekly.Time == "" {
			c.Mail.Weekly.Time = "09:00"
		}
		if _, _, _, err := c.Mail.Weekly.parse(); err != nil {
			bad("weekly: %w", err)
		}
	}
	if c.Mail == nil && c.Serve == nil {
		bad("a watcher needs mail, or serve to hand over what it finds")
	}
	return errors.Join(errs...)
}

func isHTTPS(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

func (w Weekly) parse() (time.Weekday, int, int, error) {
	t, err := time.Parse("15:04", w.Time)
	if err != nil {
		return 0, 0, 0, err
	}
	for d := time.Sunday; d <= time.Saturday; d++ {
		if strings.EqualFold(d.String(), w.Day) {
			return d, t.Hour(), t.Minute(), nil
		}
	}
	return 0, 0, 0, fmt.Errorf("%q is not a day of the week", w.Day)
}

// slot returns the last time at or before now at which a weekly letter is
// due. It is a wall clock time in loc, so summer time does not move it.
func (w Weekly) slot(now time.Time, loc *time.Location) time.Time {
	day, h, m, _ := w.parse()
	l := now.In(loc)
	back := (int(l.Weekday()) - int(day) + 7) % 7
	t := time.Date(l.Year(), l.Month(), l.Day()-back, h, m, 0, 0, loc)
	if t.After(now) {
		t = time.Date(l.Year(), l.Month(), l.Day()-back-7, h, m, 0, 0, loc)
	}
	return t
}
