package store

// Changing and deleting an address (PROTOCOL.md, sections 6.8 and 6.9).
// Block 0900-0999.
func init() {
	register("0900_address_change", schemaAddressChange)
	register("0901_own_domain_changes", schemaOwnDomainChanges)
}

// schemaAddressChange ties the addresses of one person at this post office
// together. Everything the office counts for or holds for a person goes
// under the first address the person had here (addresses.person), so a
// change moves none of it and sheds none of it; change.go says which
// tables follow the address instead.
//
//   - addresses.person is empty for someone who never changed: the address
//     itself. addresses.left_at is when the person left the address; a left
//     address keeps its last record and its history, for address-moved
//     answers and their proofs.
//   - address_left holds the signed pointer of each address left, and
//     whether it is shown.
//   - address_people has a row for a person who changed at least once: how
//     often, without an account to count it under; the SHA-256 of the body
//     of the last change, so that a retry gets the same answer; and, for
//     someone who moved to another post office, when the devices are
//     forgotten.
//   - address_changes counts the changes of a registration account, for
//     good, so that deleting an address and registering again does not get
//     around the limit.
//   - address_deletions holds the deletions that wait.
//   - push_handles.domain is the domain a handle was issued to: the push
//     gateway takes signals for it only from that domain (section 11.4),
//     also after a change to an address on another one. Empty, as before
//     this migration: the domain of the device's address.
const schemaAddressChange = `
ALTER TABLE addresses ADD COLUMN person TEXT NOT NULL DEFAULT '';
ALTER TABLE addresses ADD COLUMN left_at INTEGER NOT NULL DEFAULT 0;
-- Only the addresses of people who changed are in these: finding the person
-- of an address reads no record.
CREATE INDEX addresses_changed ON addresses(address, person, left_at) WHERE person != '';
CREATE INDEX addresses_person ON addresses(person, left_at) WHERE person != '';
CREATE TABLE address_left (
	address TEXT PRIMARY KEY,
	pointer BLOB NOT NULL,             -- move pointer signed by the identity key of the address
	issued  INTEGER NOT NULL,
	show    INTEGER NOT NULL           -- 1: whoever asks for the address gets the pointer
);
CREATE TABLE address_people (
	person      TEXT PRIMARY KEY,      -- the first address the person had here
	changes     INTEGER NOT NULL DEFAULT 0, -- changes of a person registered without an account
	last_change BLOB,                  -- SHA-256 of the body of the last change
	forget_at   INTEGER NOT NULL DEFAULT 0  -- moved to another post office: when the devices are forgotten; 0 otherwise
);
CREATE INDEX address_people_forget ON address_people(forget_at) WHERE forget_at > 0;
CREATE TABLE address_changes (
	account BLOB PRIMARY KEY,          -- keyed hash of a registration account (reg_accounts)
	changes INTEGER NOT NULL
);
CREATE TABLE address_deletions (
	person TEXT PRIMARY KEY,
	at     INTEGER NOT NULL            -- when the address is deleted unless a device cancels
);
CREATE INDEX address_deletions_at ON address_deletions(at);
ALTER TABLE push_handles ADD COLUMN domain TEXT NOT NULL DEFAULT '';
CREATE INDEX kt_former_devices_address ON kt_former_devices(address);
`

// schemaOwnDomainChanges counts apart the changes to a new name on a domain
// the person hosts here (section 6.8): they use up only names of the
// person's own domain, so they have a limit of their own. Like the other
// changes they are counted per registration account in address_changes,
// for good, and in address_people for a person without one.
const schemaOwnDomainChanges = `
ALTER TABLE address_people ADD COLUMN own_domain_changes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE address_changes ADD COLUMN own_domain_changes INTEGER NOT NULL DEFAULT 0;
`
