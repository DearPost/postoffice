package store

// Schema of the bounded envelope cache (PROTOCOL.md, sections 8.2 and 8.3).
//
// Envelope bodies live in a preallocated area file, not in SQLite. SQLite
// keeps only metadata: which extents of the area an item occupies, the
// per-item key its body is sealed with, the free-space index and the usage
// counters that the fair shares are checked against.
//
//   - items gains:
//     ref, a stable handle that extents point to (rowids may change on
//     VACUUM);
//     seq, the commit order, copied to item_pending so a device pages
//     through its items with an index range instead of a sort;
//     state: 0 while the body is being written, 1 ready, 2 lost (the body
//     could not be read back; the sender gets a return);
//     sender_domain and charge (area bytes the item is charged for);
//     body_key, NULL for items kept inline in items.data (return notices,
//     which carry no content, and items stored before the area existed).
//   - cache_extents maps area extents to items; off is the rowid, so a walk
//     in offset order is a plain b-tree scan.
//   - cache_free is the free-space index: best fit by (len, off),
//     coalescing by off.
//   - cache_usage holds bytes and item counts per sender, per sending
//     domain and in total, so a fair-share check is a point lookup (since
//     0504, per sender and domain only for uploads not accepted yet).
//   - cache_meta holds the area identity and size.
//
// The remaining indexes serve hot queries of other tables that the
// periodic sweep runs.
//
// None of these migrations can be undone: a post office binary from before
// them cannot open the database afterwards. Going back to such a binary
// needs a fresh data directory (the envelopes waiting in the cache are
// lost; their senders' devices send them again after their returns).
func init() {
	register("0501_cache_area", schemaCacheArea)
	register("0502_cache_guard", schemaCacheGuard)
	register("0503_cache_uploads", schemaCacheUploads)
	register("0504_cache_charges", schemaCacheCharges)
	register("0505_cache_repeats", schemaCacheRepeats)
	register("0506_cache_names", schemaCacheNames)
	register("0507_cache_live", schemaCacheLive)
	register("0508_cache_marks", schemaCacheMarks)
}

const schemaCacheArea = `
ALTER TABLE items ADD COLUMN ref INTEGER;
ALTER TABLE items ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE items ADD COLUMN state INTEGER NOT NULL DEFAULT 1;
ALTER TABLE items ADD COLUMN sender_domain TEXT NOT NULL DEFAULT '';
ALTER TABLE items ADD COLUMN charge INTEGER NOT NULL DEFAULT 0;
ALTER TABLE items ADD COLUMN body_key BLOB;
UPDATE items SET
	ref = rowid,
	seq = rowid,
	charge = MAX(4096, ((size + 4095) / 4096) * 4096),
	sender_domain = CASE WHEN instr(sender, '@') > 0 THEN substr(sender, instr(sender, '@') + 1) ELSE '' END;
CREATE UNIQUE INDEX items_ref ON items(ref);
DROP INDEX IF EXISTS items_sender;
CREATE INDEX items_sender_expires ON items(sender, expires);
CREATE INDEX items_domain_expires ON items(sender_domain, expires);
CREATE INDEX items_unready ON items(state) WHERE state <> 1;

ALTER TABLE item_pending ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;
UPDATE item_pending SET seq = COALESCE((SELECT i.seq FROM items i WHERE i.kind = item_pending.kind AND i.id = item_pending.id), 0);
DROP INDEX IF EXISTS item_pending_device;
CREATE INDEX item_pending_device_seq ON item_pending(device_id, seq);

CREATE TABLE cache_meta (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
);
CREATE TABLE cache_extents (
	off INTEGER PRIMARY KEY,
	len INTEGER NOT NULL,
	ref INTEGER NOT NULL,
	idx INTEGER NOT NULL
);
CREATE INDEX cache_extents_ref ON cache_extents(ref, idx);
CREATE TABLE cache_free (
	off INTEGER PRIMARY KEY,
	len INTEGER NOT NULL
);
CREATE INDEX cache_free_len ON cache_free(len, off);
CREATE TABLE cache_usage (
	key   TEXT PRIMARY KEY,
	bytes INTEGER NOT NULL,
	items INTEGER NOT NULL
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS outbox_returns_next_try ON outbox_returns(next_try);
CREATE INDEX IF NOT EXISTS outbox_returns_expires ON outbox_returns(expires);
CREATE INDEX IF NOT EXISTS record_history_stored ON record_history(stored);
`

// schemaCacheGuard makes the store the only writer of items: a row without
// a ref, or a ready row or pending row without a place in the delivery
// order, would never be delivered and would stop the sweep. Code that
// needs an item stores it with PutItem or PutInline (or putInline inside
// its own writer transaction); a direct INSERT fails loudly instead.
const schemaCacheGuard = `
CREATE TRIGGER items_store_only BEFORE INSERT ON items
WHEN NEW.ref IS NULL OR NEW.charge <= 0 OR (NEW.state = 1 AND NEW.seq <= 0)
BEGIN
	SELECT RAISE(ABORT, 'items are written only by the store (PutItem, PutInline)');
END;
CREATE TRIGGER item_pending_store_only BEFORE INSERT ON item_pending
WHEN NEW.seq <= 0
BEGIN
	SELECT RAISE(ABORT, 'item_pending is written only by the store (PutItem, PutInline)');
END;
`

// schemaCacheUploads lets bodies stream into the area as they arrive.
//
//   - items gains seal (how its body is sealed: 1, chunks of 1 MiB bound
//     to kind and id; 2, chunks of 64 KiB bound to the ref, so a body is
//     sealed before its envelope id is known), remote (the sender is on
//     another post office: the item counts toward what all of them may
//     hold together) and written (the bytes of a resumable upload that
//     are on stable storage).
//   - items and item_pending are keyed by kind, recipient address and
//     id: an envelope id names one envelope for one recipient, so an id
//     that a sender uses again for another recipient is another envelope,
//     and nothing a sender sees depends on whether an envelope with that
//     id waits for someone else.
//   - A resumable upload is an item in state 3 of kind 'upload', its
//     address its sender, its id the upload id, its data the caller's
//     description of the upload,
//     until it becomes an envelope or expires. uploads_done remembers
//     finished uploads until they would have expired, so a client that
//     lost the last answer learns that the upload went through.
//   - outbox_returns is keyed by envelope and recipient, so two envelopes
//     that share an id never share a return, and names the domain a
//     return goes to; outbox_domains holds one queue per such domain, with
//     when it is due and how often in a row its post office failed, so a
//     slow or unreachable post office holds up only its own returns.
//   - Dropping item_pending drops the push trigger push_wake_on_item
//     (0400) with it, so it is created again.
const schemaCacheUploads = `
CREATE TABLE items_v2 (
	kind          TEXT NOT NULL,
	address       TEXT NOT NULL,
	id            BLOB NOT NULL,
	sender        TEXT NOT NULL,
	size          INTEGER NOT NULL,
	expires       INTEGER NOT NULL,
	acked_any     INTEGER NOT NULL DEFAULT 0,
	data          BLOB NOT NULL,
	ref           INTEGER,
	seq           INTEGER NOT NULL DEFAULT 0,
	state         INTEGER NOT NULL DEFAULT 1,
	sender_domain TEXT NOT NULL DEFAULT '',
	charge        INTEGER NOT NULL DEFAULT 0,
	body_key      BLOB,
	seal          INTEGER NOT NULL DEFAULT 1,
	remote        INTEGER NOT NULL DEFAULT 0,
	written       INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (kind, address, id)
);
INSERT INTO items_v2(kind, address, id, sender, size, expires, acked_any, data, ref, seq, state, sender_domain, charge, body_key)
	SELECT kind, address, id, sender, size, expires, acked_any, data, ref, seq, state, sender_domain, charge, body_key FROM items;
DROP TABLE items;
ALTER TABLE items_v2 RENAME TO items;
CREATE UNIQUE INDEX items_ref ON items(ref);
CREATE INDEX items_expires ON items(expires);
CREATE INDEX items_sender_expires ON items(sender, expires);
CREATE INDEX items_domain_expires ON items(sender_domain, expires);
CREATE INDEX items_unready ON items(state) WHERE state <> 1;
CREATE INDEX items_uploads ON items(expires) WHERE state = 3;
CREATE INDEX items_remote_expires ON items(expires) WHERE remote = 1;
CREATE TRIGGER items_store_only BEFORE INSERT ON items
WHEN NEW.ref IS NULL OR NEW.charge <= 0 OR (NEW.state = 1 AND NEW.seq <= 0)
BEGIN
	SELECT RAISE(ABORT, 'items are written only by the store (PutItem, PutInline)');
END;

CREATE TABLE item_pending_v2 (
	kind      TEXT NOT NULL,
	address   TEXT NOT NULL,
	id        BLOB NOT NULL,
	device_id BLOB NOT NULL,
	seq       INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (kind, address, id, device_id)
);
INSERT INTO item_pending_v2(kind, address, id, device_id, seq)
	SELECT p.kind, i.address, p.id, p.device_id, p.seq FROM item_pending p JOIN items i ON i.kind = p.kind AND i.id = p.id;
DROP TABLE item_pending;
ALTER TABLE item_pending_v2 RENAME TO item_pending;
CREATE INDEX item_pending_device_seq ON item_pending(device_id, seq);
CREATE INDEX item_pending_device_key ON item_pending(device_id, kind, id);
CREATE TRIGGER item_pending_store_only BEFORE INSERT ON item_pending
WHEN NEW.seq <= 0
BEGIN
	SELECT RAISE(ABORT, 'item_pending is written only by the store (PutItem, PutInline)');
END;
` + pushWakeOnItem + `
CREATE TABLE outbox_returns_v2 (
	envelope_id BLOB NOT NULL,
	address     TEXT NOT NULL,
	sender      TEXT NOT NULL,
	domain      TEXT NOT NULL,
	reason      TEXT NOT NULL,
	attempts    INTEGER NOT NULL DEFAULT 0,
	next_try    INTEGER NOT NULL,
	expires     INTEGER NOT NULL,
	PRIMARY KEY (envelope_id, address)
);
INSERT INTO outbox_returns_v2(envelope_id, address, sender, domain, reason, attempts, next_try, expires)
	SELECT envelope_id, '', sender,
		CASE WHEN instr(sender, '@') > 0 THEN substr(sender, instr(sender, '@') + 1) ELSE '' END,
		reason, attempts, next_try, expires
	FROM outbox_returns;
DROP TABLE outbox_returns;
ALTER TABLE outbox_returns_v2 RENAME TO outbox_returns;
CREATE INDEX outbox_returns_domain ON outbox_returns(domain, next_try);
CREATE INDEX outbox_returns_expires ON outbox_returns(expires);

CREATE TABLE outbox_domains (
	domain   TEXT PRIMARY KEY,
	next_try INTEGER NOT NULL,
	failures INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX outbox_domains_next_try ON outbox_domains(next_try);
INSERT INTO outbox_domains(domain, next_try) SELECT domain, MIN(next_try) FROM outbox_returns GROUP BY domain;

CREATE TABLE uploads_done (
	upload_id BLOB PRIMARY KEY,
	sender    TEXT NOT NULL,
	size      INTEGER NOT NULL,
	expires   INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX uploads_done_expires ON uploads_done(expires);
`

// schemaCacheCharges makes the fair shares rolling charges and credits the
// cache-wide limits hourly, so that no answer to a sender depends on
// whether an envelope was picked up (see charges.go).
//
//   - cache_charges holds, per party and per full hour, what the party had
//     accepted whose charges end then (bytes and items). A party is a
//     sender address, a sending domain or another post office leaving
//     return notices, named by a keyed hash; the key is in cache_meta.
//     Rows name no envelope and no recipient.
//   - cache_held holds, per cache-wide limit (the usage counter keys "*",
//     "r" and "i") and per full hour, the bytes accepted items left before
//     it: the limit counts them until then.
//   - The mark charges_from_items has the store charge the items already
//     stored at its next start: the party keys need the hash key, which
//     SQL does not have.
//   - The indexes for the old Retry-After estimates go.
const schemaCacheCharges = `
CREATE TABLE cache_charges (
	party BLOB NOT NULL,
	until INTEGER NOT NULL,
	bytes INTEGER NOT NULL,
	items INTEGER NOT NULL,
	PRIMARY KEY (party, until)
) WITHOUT ROWID;
CREATE INDEX cache_charges_until ON cache_charges(until);
CREATE TABLE cache_held (
	scope TEXT NOT NULL,
	until INTEGER NOT NULL,
	bytes INTEGER NOT NULL,
	PRIMARY KEY (scope, until)
) WITHOUT ROWID;
CREATE INDEX cache_held_until ON cache_held(until);
INSERT INTO cache_meta(key, value) VALUES ('charges_from_items', x'01');
DROP INDEX IF EXISTS items_domain_expires;
DROP INDEX IF EXISTS items_remote_expires;
`

// schemaCacheRepeats remembers the envelopes a post office accepted or
// passed on, so that a retry of one is answered at once (see repeats.go).
// A row is a tag (a keyed hash of the sender and the SHA-256 of the
// envelope as the sender declared it; the key is the one of the charges)
// and the hour it ends: no address and no envelope id. The count of rows
// is the usage counter "t".
const schemaCacheRepeats = `
CREATE TABLE cache_repeats (
	tag BLOB PRIMARY KEY,
	until INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX cache_repeats_until ON cache_repeats(until);
`

// schemaCacheNames keeps fewer names (see keys.go and PROTOCOL.md, section
// 14), and gives each repeat tag a party (see repeats.go).
//
//   - outbox_returns no longer names the recipient of the envelope a return
//     is for: a row is the envelope id, the sender to tell, the sender's
//     domain, the reason and the schedule. Each removed envelope queues one
//     return in the same transaction, so nothing needs the recipient to
//     tell two returns apart.
//   - uploads_finished remembers a finished upload by a keyed hash of its
//     sender and id, with no sender, size or id in clear. The store
//     converts the rows of uploads_done at its next start, since SQL does
//     not have the key, and drops that table.
//   - cache_repeats gains the party each tag counts against;
//     cache_repeat_parties counts the tags of each party, with its class
//     (the first byte of the party), so the bounds of a party and of a
//     class are point lookups. The tags kept from before count against one
//     party of their own ('L'), which no new tag joins, and end within 169
//     hours. The class totals are the usage counters "t:" and the class,
//     rebuilt at every start.
//   - Envelopes kept inline from before the cache area count apart from
//     return notices from then on (the usage counter "l"), rebuilt at every
//     start as well.
const schemaCacheNames = `
CREATE TABLE outbox_returns_v3 (
	ref         INTEGER PRIMARY KEY,
	envelope_id BLOB NOT NULL,
	sender      TEXT NOT NULL,
	domain      TEXT NOT NULL,
	reason      TEXT NOT NULL,
	attempts    INTEGER NOT NULL DEFAULT 0,
	next_try    INTEGER NOT NULL,
	expires     INTEGER NOT NULL
);
INSERT INTO outbox_returns_v3(envelope_id, sender, domain, reason, attempts, next_try, expires)
	SELECT envelope_id, sender, domain, reason, attempts, next_try, expires FROM outbox_returns ORDER BY next_try;
DROP TABLE outbox_returns;
ALTER TABLE outbox_returns_v3 RENAME TO outbox_returns;
CREATE INDEX outbox_returns_domain ON outbox_returns(domain, next_try);
CREATE INDEX outbox_returns_expires ON outbox_returns(expires);

CREATE TABLE uploads_finished (
	tag     BLOB PRIMARY KEY,
	expires INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX uploads_finished_expires ON uploads_finished(expires);

CREATE TABLE cache_repeats_v2 (
	tag   BLOB PRIMARY KEY,
	party BLOB NOT NULL,
	until INTEGER NOT NULL
) WITHOUT ROWID;
INSERT INTO cache_repeats_v2(tag, party, until) SELECT tag, x'4c', until FROM cache_repeats;
DROP TABLE cache_repeats;
ALTER TABLE cache_repeats_v2 RENAME TO cache_repeats;
CREATE INDEX cache_repeats_until ON cache_repeats(until);
CREATE INDEX cache_repeats_party ON cache_repeats(party, until);
CREATE TABLE cache_repeat_parties (
	party BLOB PRIMARY KEY,
	class INTEGER NOT NULL,
	tags  INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX cache_repeat_parties_class ON cache_repeat_parties(class, tags);
INSERT INTO cache_repeat_parties(party, class, tags) SELECT x'4c', 76, COUNT(*) FROM cache_repeats HAVING COUNT(*) > 0;
DELETE FROM cache_usage WHERE key = 't';
`

// 0507: the live parties of other post offices.
//
//   - cache_live holds the parties of other post offices (a bucket of
//     their senders, their domain, their return notices) that are charged
//     under their own names, each until its last charge ends. Each class
//     holds at most a bound of them (charges.go, liveName); a party that
//     finds its class full is charged in an overflow group of its class.
//     The party key is that of cache_charges: a class byte and a keyed
//     hash, never a name in clear.
//   - cache_usage counts them per class, under "a:" and the class byte.
//
// Parties charged before 0507 are not live: the first charge after it
// admits them while their class has room. Their earlier charges count for
// their shares until they end.
const schemaCacheLive = `
CREATE TABLE cache_live (
	party BLOB PRIMARY KEY,
	until INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX cache_live_until ON cache_live(until);
`

// 0508: what 0503 and 0504 leave for a program that converts older rows
// goes: there are none.
const schemaCacheMarks = `
DROP TABLE IF EXISTS uploads_done;
DELETE FROM cache_meta WHERE key IN ('charges_from_items', 'charge_key');
`
