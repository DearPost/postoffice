package store

// Registration and address security (PROTOCOL.md, sections 5.3, 6.7, 9.1,
// 13.1): accounts counted by a keyed hash, single-use challenges, App
// Attest keys, rebinds on hold, domains hosted for their owners.
func init() {
	register("0300_registration", schemaRegistration)
	register("0301_registration_meta", `DROP TABLE reg_meta;`) // nothing uses it
}

const schemaRegistration = `
CREATE TABLE reg_accounts (
	account BLOB PRIMARY KEY,         -- HMAC of provider and subject, keyed with the office secret
	issued  INTEGER NOT NULL          -- addresses ever issued to the account
);
CREATE TABLE reg_address_accounts (
	address TEXT PRIMARY KEY,
	account BLOB NOT NULL
);
CREATE INDEX reg_address_accounts_account ON reg_address_accounts(account);
CREATE TABLE reg_skeletons (
	hash BLOB PRIMARY KEY             -- SHA-256 of the look-alike skeleton of an issued address
);
CREATE TABLE reg_challenges (
	id      BLOB PRIMARY KEY,         -- used challenges, kept until they expire
	expires INTEGER NOT NULL
);
CREATE INDEX reg_challenges_expires ON reg_challenges(expires);
CREATE TABLE reg_appattest_keys (
	key_id     BLOB PRIMARY KEY,
	public_key BLOB NOT NULL,
	counter    INTEGER NOT NULL,
	last_used  INTEGER NOT NULL
);
CREATE INDEX reg_appattest_keys_last_used ON reg_appattest_keys(last_used);
CREATE TABLE reg_rebinds (
	address      TEXT PRIMARY KEY,
	version      INTEGER NOT NULL,     -- record version that carries the rebind
	requested    INTEGER NOT NULL,
	active_from  INTEGER NOT NULL,
	state        TEXT NOT NULL,        -- pending, done, cancelled
	cancelled_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX reg_rebinds_due ON reg_rebinds(state, active_from);
CREATE TABLE reg_domains (
	domain        TEXT NOT NULL,
	owner         TEXT NOT NULL,       -- address that asked to host the domain
	token         BLOB NOT NULL,
	state         TEXT NOT NULL,       -- pending, active, suspended
	created       INTEGER NOT NULL,
	last_verified INTEGER NOT NULL DEFAULT 0,
	failures      INTEGER NOT NULL DEFAULT 0,
	problem       TEXT NOT NULL DEFAULT '',
	next_check    INTEGER NOT NULL,
	streak_checks INTEGER NOT NULL DEFAULT 0, -- validated checks in a row while another owner's claim is suspended
	streak_first  INTEGER NOT NULL DEFAULT 0, -- time of the first of them
	rev           INTEGER NOT NULL DEFAULT 0, -- grows on every save; a check saves only onto the revision it read
	others        TEXT NOT NULL DEFAULT '',   -- TXT records of other claims seen at the owner name, one per line
	alerted       INTEGER NOT NULL DEFAULT 0, -- when this claim last alerted the owner of a suspended domain
	alive         INTEGER NOT NULL DEFAULT 0, -- when a pending claim last checked out while the domain was free or suspended; never shown
	slot_anchor   INTEGER NOT NULL DEFAULT 0, -- where the takeover slots of a claim waiting for a suspended domain start: a random time, never shown
	neutral       INTEGER NOT NULL DEFAULT 0, -- checks in a row the zone's servers kept from deciding anything; the next one backs off
	problem_until INTEGER NOT NULL DEFAULT 0, -- if not 0, when the problem of a failed check gives way to that of the passing checks since: a random time, never shown
	PRIMARY KEY (domain, owner)
);
CREATE UNIQUE INDEX reg_domains_served ON reg_domains(domain) WHERE state != 'pending';
CREATE INDEX reg_domains_owner ON reg_domains(owner);
CREATE INDEX reg_domains_next_check ON reg_domains(next_check);
CREATE TABLE reg_hosted_addresses (
	address TEXT PRIMARY KEY,
	domain  TEXT NOT NULL,
	owner   TEXT NOT NULL,             -- owner of the domain who gave the address out
	closed  INTEGER NOT NULL DEFAULT 0 -- when the domain passed to another owner; 0 while open
);
CREATE INDEX reg_hosted_addresses_owner ON reg_hosted_addresses(domain, owner, closed);
CREATE TABLE reg_moves (
	address TEXT PRIMARY KEY,          -- a closed address
	pointer BLOB NOT NULL,             -- move pointer signed by its identity key (PROTOCOL.md, section 6.8)
	issued  INTEGER NOT NULL
);
CREATE TABLE reg_grants (
	hash    BLOB PRIMARY KEY,          -- SHA-256 of the grant
	domain  TEXT NOT NULL,
	address TEXT NOT NULL,
	owner   TEXT NOT NULL,             -- owner of the domain who gave the grant
	expires INTEGER NOT NULL
);
CREATE INDEX reg_grants_domain ON reg_grants(domain);
CREATE INDEX reg_grants_expires ON reg_grants(expires);
CREATE TABLE reg_name_refusals (
	account BLOB PRIMARY KEY,          -- keyed hash of an account refused names after attestation
	until   INTEGER NOT NULL,          -- end of the window the count is for
	count   INTEGER NOT NULL
);
CREATE INDEX reg_name_refusals_until ON reg_name_refusals(until);
CREATE TABLE reg_claim_adds (
	account BLOB PRIMARY KEY,          -- keyed hash of a registration account, or "address:" and an address without one
	until   INTEGER NOT NULL,          -- end of the window the count is for
	count   INTEGER NOT NULL           -- domain claims added in it
);
CREATE INDEX reg_claim_adds_until ON reg_claim_adds(until);
CREATE TABLE reg_name_grants (
	name    BLOB PRIMARY KEY,          -- keyed hash of an address the operator lets pass the reserved file once
	code    BLOB NOT NULL,             -- keyed hash of the grant's one-time code with the address
	expires INTEGER NOT NULL
);
CREATE INDEX reg_name_grants_expires ON reg_name_grants(expires);
CREATE TABLE reg_meta (
	key   TEXT PRIMARY KEY,
	value BLOB NOT NULL
);
`
