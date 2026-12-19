package store

// Prekey hand-out order (PROTOCOL.md, sections 6.3 and 9.10): per device the
// watermark next_prekey_id, one more than the highest prekey id ever
// accepted, and the SHA-256 of the body of the last stock replace applied.
// The row goes with the device.
func init() {
	register("0700_prekey_order", schemaPrekeyOrder)
}

const schemaPrekeyOrder = `
CREATE TABLE prekey_state (
	device_id    BLOB PRIMARY KEY,
	next_id      INTEGER NOT NULL,     -- one more than the highest prekey id accepted from the device
	replace_hash BLOB                  -- SHA-256 of the body of the last stock replace applied
);
-- Before this migration ids were not tracked: the highest id still held is
-- the best known lower bound.
INSERT INTO prekey_state(device_id, next_id)
	SELECT device_id, MAX(prekey_id) + 1 FROM prekeys GROUP BY device_id;
CREATE TRIGGER prekey_state_device_gone AFTER DELETE ON devices
BEGIN
	DELETE FROM prekey_state WHERE device_id = OLD.device_id;
END;
`
