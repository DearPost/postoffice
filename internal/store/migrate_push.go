package store

// Schema of push signals (PROTOCOL.md, sections 9.7 and 11).
//
// push_handles (from 0001) gets the gateway a handle belongs to and when
// the handle expires. Handles stored before this migration came from an
// earlier draft that no gateway issues, so they are dropped; devices
// register again.
//
// push_outbox holds at most one row per device that has a push handle:
// "this device has something new and has not been woken for it yet". Its
// size is bounded by the number of devices. A trigger adds the row in the
// same transaction that stores an item for the device, so a crash can never
// lose a wake-up, whatever code path stores the item. Every further item
// raises gen, so a signal that was in flight while a new item arrived does
// not clear the row (UpdatePushes). Directly passed items are never stored
// and never wake anyone.
//
// A row goes away when its handle goes: the device removed it, it expired,
// the gateway reported it dead, or the device left the address record
// (0401).
// pushWakeOnItem queues a push signal for every item stored for a device
// with a push handle. A migration that rebuilds item_pending drops the
// trigger with the table and must create it again.
const pushWakeOnItem = `CREATE TRIGGER push_wake_on_item AFTER INSERT ON item_pending
WHEN EXISTS (SELECT 1 FROM push_handles h WHERE h.device_id = NEW.device_id)
BEGIN
	INSERT INTO push_outbox(device_id, due, gen) VALUES (NEW.device_id, 0, 1)
	ON CONFLICT(device_id) DO UPDATE SET gen = gen + 1;
END;
`

func init() {
	register("0400_push", `
DELETE FROM push_handles;
ALTER TABLE push_handles ADD COLUMN gateway TEXT NOT NULL DEFAULT '';
ALTER TABLE push_handles ADD COLUMN expires INTEGER NOT NULL DEFAULT 0;
CREATE INDEX push_handles_expires ON push_handles(expires);
CREATE TABLE push_outbox (
	device_id BLOB PRIMARY KEY,
	due       INTEGER NOT NULL,           -- Unix time; 0 means now
	gen       INTEGER NOT NULL,           -- grows with every new reason to wake
	attempts  INTEGER NOT NULL DEFAULT 0, -- attempts in a row that did not wake the device
	since     INTEGER NOT NULL DEFAULT 0, -- when the sender first saw the row; 0 not yet
	refill    INTEGER NOT NULL DEFAULT 0  -- 1: wake to upload prekeys
);
CREATE INDEX push_outbox_due ON push_outbox(due);
`+pushWakeOnItem+`CREATE TRIGGER push_forget_with_handle AFTER DELETE ON push_handles
BEGIN
	DELETE FROM push_outbox WHERE device_id = OLD.device_id;
END;
`)
}

// 0401: a device's handle goes with the device, whatever code path deletes
// it, so nothing periodic has to look for orphans. The handle's trigger then
// removes its wake-up. Rows orphaned before the trigger existed are deleted
// once here. Wake-ups being retried are pruned by age on an index.
func init() {
	register("0401_push_devices", `
CREATE TRIGGER push_forget_with_device AFTER DELETE ON devices
BEGIN
	DELETE FROM push_handles WHERE device_id = OLD.device_id;
END;
DELETE FROM push_handles WHERE NOT EXISTS (SELECT 1 FROM devices d WHERE d.device_id = push_handles.device_id);
DELETE FROM push_outbox WHERE NOT EXISTS (SELECT 1 FROM push_handles h WHERE h.device_id = push_outbox.device_id);
CREATE INDEX push_outbox_since ON push_outbox(since) WHERE since > 0;
`)
}

// 0402: the latest ticket each push gateway gave for each of our domains
// (PROTOCOL.md, section 11.5), sent back with the next requests so that the
// gateway checks them before any limit of our network. One row per gateway
// and domain; a row not renewed for a long time is pruned.
func init() {
	register("0402_push_tickets", `
CREATE TABLE push_tickets (
	gateway TEXT NOT NULL,
	domain  TEXT NOT NULL,
	ticket  TEXT NOT NULL,
	updated INTEGER NOT NULL, -- Unix time
	PRIMARY KEY (gateway, domain)
) WITHOUT ROWID;
`)
}
