package store

// Key transparency (PROTOCOL.md, section 16). Migrations 0200-0299.

func init() {
	register("0200_kt", schemaKT)
	register("0201_record_history_superseded", schemaRecordSuperseded)
	register("0202_record_history_superseded_trigger", schemaSupersededTrigger)
	register("0203_kt_witness_stall_heads", schemaStallHeads)
	register("0204_kt_queue_address", schemaQueueAddress)
	register("0205_kt_binding", schemaBinding)
}

// The VRF key key transparency in this database was started with, by the
// SHA-256 of its public key, and the name of the log. A vrf.key that the
// database is not bound to may come from an office whose log published
// from a database that is gone: the office then starts no log of its own
// from this one without -kt-new-generation (Store.KTBinding).
const schemaBinding = `
CREATE TABLE kt_binding (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	vrf_key_sha256 BLOB NOT NULL,
	log TEXT NOT NULL
);
`

// A version waiting for the tree names its address, so that publishing it
// marks the version before as superseded at the time it entered the tree
// (Store.KTPublish). Versions queued before this migration have none; the
// trigger of 0202 marked their predecessors when they were stored.
const schemaQueueAddress = `
ALTER TABLE kt_queue ADD COLUMN address TEXT;
`

// Every version stored marks the one before as superseded, whichever code
// stores it: other writers of record_history, and a binary from before
// 0201 that does not know the column. Publishing the new version moves the
// mark to the time it entered the tree (Store.KTPublish); a version that
// never enters it keeps the time it was stored.
const schemaSupersededTrigger = `
CREATE TRIGGER record_history_supersede AFTER INSERT ON record_history
BEGIN
	UPDATE record_history SET superseded = NEW.stored
	WHERE address = NEW.address AND version = NEW.version - 1 AND superseded IS NULL;
END;
UPDATE record_history SET superseded = (SELECT n.stored FROM record_history n
	WHERE n.address = record_history.address AND n.version = record_history.version + 1)
WHERE superseded IS NULL;
`

// A witness keeps the heads around a stall, as the log signed them: the
// last it accepted and a later one the log asked it to cosign.
const schemaStallHeads = `
ALTER TABLE kt_witnessed ADD COLUMN stalled_last BLOB;
ALTER TABLE kt_witnessed ADD COLUMN stalled_ahead BLOB;
ALTER TABLE kt_witness_restarts ADD COLUMN stalled_last BLOB;
ALTER TABLE kt_witness_restarts ADD COLUMN stalled_ahead BLOB;
`

// A version of a record is kept for 30 days after the next version
// replaced it (section 16.13): the time it was superseded, indexed for
// the rows that have one, lets pruning touch only those.
const schemaRecordSuperseded = `
ALTER TABLE record_history ADD COLUMN superseded INTEGER;
UPDATE record_history SET superseded = (SELECT n.stored FROM record_history n
	WHERE n.address = record_history.address AND n.version = record_history.version + 1);
CREATE INDEX record_history_superseded ON record_history(superseded) WHERE superseded IS NOT NULL;
`

const schemaKT = `
-- The office's log, one row, written when the generation is complete. A
-- generation (section 16.12) starts with the addresses that exist at its
-- start in the tree of epoch 0.
CREATE TABLE kt_meta (
	id          INTEGER PRIMARY KEY CHECK (id = 1),
	log         TEXT NOT NULL,
	vrf_key     BLOB NOT NULL,
	generation  INTEGER NOT NULL,
	gen_start   INTEGER NOT NULL, -- Unix time of the head of epoch 0
	open        INTEGER NOT NULL, -- lowest epoch a new version may be assigned to
	published   INTEGER NOT NULL, -- latest published epoch
	sealed      INTEGER NOT NULL, -- latest epoch closed for new versions
	sealed_time INTEGER NOT NULL  -- head time of the sealed epoch
);

-- A generation being seeded: set when the previous one is wiped, deleted
-- with the row of kt_meta that completes the new one, so that seeding
-- restarts after a crash with the same generation number.
CREATE TABLE kt_seed (
	id         INTEGER PRIMARY KEY CHECK (id = 1),
	generation INTEGER NOT NULL
);

-- Record versions are admitted to the log in the transaction that stores
-- them (Store.ktRecordAdded). The trigger is the safety net for any code path
-- that stores a version without it: the version waits here and is admitted
-- in the background, or recorded in kt_stuck if it cannot be.
CREATE TABLE kt_inbox (
	seq     INTEGER PRIMARY KEY AUTOINCREMENT,
	address TEXT NOT NULL,
	version INTEGER NOT NULL
);
CREATE INDEX kt_inbox_address ON kt_inbox(address);
CREATE TRIGGER kt_record_added AFTER INSERT ON record_history BEGIN
	INSERT INTO kt_inbox(address, version) VALUES (NEW.address, NEW.version);
END;

-- Record versions that could not enter the log. The address gets no proofs
-- until the operator starts a new generation (README, "Key transparency").
CREATE TABLE kt_stuck (
	address TEXT NOT NULL,
	version INTEGER NOT NULL,
	found   INTEGER NOT NULL,
	PRIMARY KEY (address, version)
) WITHOUT ROWID;

-- Devices removed from an address, which may read its history for 30 days
-- (section 16.8).
CREATE TABLE kt_former_devices (
	device_id  BLOB NOT NULL,
	address    TEXT NOT NULL,
	device_key BLOB NOT NULL, -- CBOR hybrid public key
	until      INTEGER NOT NULL,
	PRIMARY KEY (device_id, address)
) WITHOUT ROWID;
CREATE INDEX kt_former_devices_until ON kt_former_devices(until);

-- Leaf versions: the current one of every address, the ones waiting for
-- the tree, and superseded ones for 30 days.
CREATE TABLE kt_versions (
	idx         BLOB NOT NULL,
	version     INTEGER NOT NULL,
	epoch       INTEGER NOT NULL,
	record_hash BLOB NOT NULL,
	prev        BLOB NOT NULL,
	PRIMARY KEY (idx, version)
) WITHOUT ROWID;

-- Number of versions assigned to each unpublished epoch, and how many of
-- them are new addresses.
CREATE TABLE kt_load (
	epoch INTEGER PRIMARY KEY,
	n     INTEGER NOT NULL,
	added INTEGER NOT NULL DEFAULT 0
);

-- Versions assigned to epochs that are not published yet.
CREATE TABLE kt_queue (
	epoch   INTEGER NOT NULL,
	idx     BLOB NOT NULL,
	version INTEGER NOT NULL,
	PRIMARY KEY (epoch, idx)
) WITHOUT ROWID;

-- Superseded versions and the epoch after which they are deleted.
CREATE TABLE kt_expire (
	due     INTEGER NOT NULL,
	idx     BLOB NOT NULL,
	version INTEGER NOT NULL,
	PRIMARY KEY (due, idx, version)
) WITHOUT ROWID;

-- Branching nodes of the tree, current value only. kt_nodes_prev keeps the
-- values a build in progress replaced (hash NULL: the node is new), so that
-- proofs for the published epoch stay valid until the next build starts,
-- and an interrupted build can be undone.
CREATE TABLE kt_nodes (
	key   BLOB PRIMARY KEY,
	epoch INTEGER NOT NULL,
	hash  BLOB NOT NULL
) WITHOUT ROWID;
CREATE TABLE kt_nodes_prev (
	key   BLOB PRIMARY KEY,
	build INTEGER NOT NULL,
	epoch INTEGER,
	hash  BLOB
) WITHOUT ROWID;

-- Heads: content forever, signatures for 30 days.
CREATE TABLE kt_heads (
	epoch  INTEGER PRIMARY KEY,
	time   INTEGER NOT NULL,
	size   INTEGER NOT NULL,
	root   BLOB NOT NULL,
	prev   BLOB NOT NULL,
	chain  BLOB NOT NULL,
	sig    BLOB,
	cosigs BLOB
);
CREATE INDEX kt_heads_signed ON kt_heads(epoch) WHERE sig IS NOT NULL;

-- Updates for witnesses, 8 days.
CREATE TABLE kt_updates (
	epoch INTEGER PRIMARY KEY,
	data  BLOB NOT NULL
);

-- Witness role: the last head accepted per log and the last one that
-- carries the log's signature, chains of recent heads to recognise forks,
-- and evidence of forks. A log that withholds an update the witness needs
-- is stalled: the witness stays at its last head and cosigns nothing later
-- until it has audited the missing epoch.
CREATE TABLE kt_witnessed (
	log           TEXT PRIMARY KEY,
	head          BLOB NOT NULL,
	signed        BLOB NOT NULL,
	updated       INTEGER NOT NULL,
	stalled_epoch INTEGER,
	stalled_since INTEGER
);
CREATE TABLE kt_witness_chains (
	log     TEXT NOT NULL,
	epoch   INTEGER NOT NULL,
	chain   BLOB NOT NULL,
	time    INTEGER NOT NULL, -- of the head, which its signed checkpoint repeats
	sig     BLOB,          -- the log's signature, for evidence; NULL across a gap
	audited INTEGER NOT NULL, -- 0 for heads accepted across a gap, never cosigned
	PRIMARY KEY (log, epoch)
) WITHOUT ROWID;
CREATE TABLE kt_witness_evidence (
	log      TEXT NOT NULL,
	epoch    INTEGER NOT NULL,
	evidence BLOB NOT NULL, -- kt-evidence, section 16.11
	found    INTEGER NOT NULL,
	PRIMARY KEY (log, epoch)
) WITHOUT ROWID;
-- Generations a log started while this witness held it stalled. A new
-- generation ends a stall, so the fact is kept past the reset, for a year,
-- for the directory maintainers (section 16.9).
CREATE TABLE kt_witness_restarts (
	log           TEXT NOT NULL,
	gen           INTEGER NOT NULL, -- the generation that started
	stalled_epoch INTEGER NOT NULL, -- the first epoch the generation before withheld
	stalled_since INTEGER NOT NULL,
	started       INTEGER NOT NULL,
	PRIMARY KEY (log, gen)
) WITHOUT ROWID;
`
