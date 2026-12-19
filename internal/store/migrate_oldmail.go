package store

// Schema for old email and abuse resistance (PROTOCOL.md, sections 12 and
// 13). Block 0600-0699.

func init() {
	register("0600_oldmail", schemaOldMail)
}

// address_settings holds the signed settings of an address (section 12.2).
// An address without a row uses the defaults: old email on, English.
//
// Standing counters decay with a half-life (section 13). They count
// replies and reports, never content and never who wrote to whom. Senders
// are keyed by a keyed hash of the address; updated is a day number.
//
// seen_hashes keeps keyed hashes that make a report or a reply count once:
// of the reported envelope, of reporter and sender, of reporter and sending
// domain, of reporting post office and sender, of the two people of a
// reply, of a local person and a sending domain, and the slots of one
// other post office per sender. outbox_reports queues reports for other
// post offices.
//
// oldmail_delivered keeps keyed hashes of old email delivered in the last
// day, so that a message retried by the sending server is answered without
// sealing it again (section 12.6). seq orders the rows for the cap.
//
// acceptance_keys holds the random keys of acceptance tags, one per key
// epoch, until the last acceptance made with one has expired (section
// 13.2).
//
// items.meta holds what a letter's devices get with it besides the
// envelope: the deterministic CBOR of its report tag and acceptances
// (section 13.2 and 13.3), empty for anything else. Items are keyed by
// kind, recipient address and id (0503), so a report tag belongs to one
// recipient. The column is added, not the table rebuilt, so the triggers
// on items and item_pending stay.
const schemaOldMail = `
CREATE TABLE address_settings (
	address   TEXT PRIMARY KEY,
	version   INTEGER NOT NULL,
	old_email INTEGER NOT NULL,
	language  TEXT NOT NULL,
	data      BLOB NOT NULL
);
CREATE TABLE sender_standing (
	sender   BLOB PRIMARY KEY,
	accepted REAL NOT NULL,
	reports  REAL NOT NULL,
	updated  INTEGER NOT NULL
);
CREATE INDEX sender_standing_updated ON sender_standing(updated);
CREATE TABLE domain_standing (
	domain   TEXT PRIMARY KEY,
	accepted REAL NOT NULL,
	reports  REAL NOT NULL,
	updated  INTEGER NOT NULL
);
CREATE INDEX domain_standing_updated ON domain_standing(updated);
CREATE TABLE seen_hashes (
	hash    BLOB PRIMARY KEY,
	expires INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX seen_hashes_expires ON seen_hashes(expires);
CREATE TABLE outbox_reports (
	id       BLOB PRIMARY KEY,
	domain   TEXT NOT NULL,
	signer   TEXT NOT NULL,
	body     BLOB NOT NULL,
	attempts INTEGER NOT NULL DEFAULT 0,
	next_try INTEGER NOT NULL,
	expires  INTEGER NOT NULL
);
CREATE INDEX outbox_reports_next ON outbox_reports(next_try);
CREATE TABLE oldmail_delivered (
	seq     INTEGER PRIMARY KEY,
	hash    BLOB NOT NULL UNIQUE,
	expires INTEGER NOT NULL
);
CREATE INDEX oldmail_delivered_expires ON oldmail_delivered(expires);
CREATE TABLE acceptance_keys (
	epoch   INTEGER PRIMARY KEY,
	key     BLOB NOT NULL,
	expires INTEGER NOT NULL
);
ALTER TABLE items ADD COLUMN meta BLOB NOT NULL DEFAULT x'';
`
