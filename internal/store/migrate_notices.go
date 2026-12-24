package store

// Visible notices of an app that is closed (PROTOCOL.md, section 11.8;
// notices.go). Block 1000-1099.
//
// items.notice is kept on the item itself, so that it goes with it, and
// nothing about when a person was last seen is kept anywhere:
//
//	> 0  Unix time at which the devices that wait for the item are due a
//	     notice, unless they fetch it before
//	 -1  the notice was given
//	  0  none, or none any more
//
// push_outbox.notice holds the notices a wake-up is to show: noticeLetters
// and noticeSecurity, together or not.
//
// Letters that wait when the migration runs are due a day after they were
// accepted, as all are (they expire after 7), and so at once if they waited
// for longer. When a warning was stored is not known; those of a rebind
// are due as if stored now, and of a domain or a deletion none are: the item
// does not say outside its body whether it warns.
func init() {
	register("1000_push_notices", `
ALTER TABLE items ADD COLUMN notice INTEGER NOT NULL DEFAULT 0;
UPDATE items SET notice = MAX(1, expires - 518400) WHERE kind = 'envelope' AND state = 1 AND acked_any = 0;
UPDATE items SET notice = CAST(strftime('%s', 'now') AS INTEGER) + 1500 WHERE kind = 'rebind' AND state = 1;
CREATE INDEX items_notice_due ON items(notice) WHERE notice > 0;
CREATE INDEX items_noticed ON items(address) WHERE notice < 0;
ALTER TABLE push_outbox ADD COLUMN notice INTEGER NOT NULL DEFAULT 0;
`)
}
