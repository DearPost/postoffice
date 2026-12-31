# Letters and the envelope cache

How the office takes and holds letters: the envelope cache and its shares, letters sent again, the fixed step on which answers come, what a sender can still learn, large letters, returns, and how big to make the cache.

- [The envelope cache](#the-envelope-cache)
- [Shares of the cache](#shares-of-the-cache)
- [Letters sent again](#letters-sent-again)
- [The answer step](#the-answer-step)
- [What a sender can still learn](#what-a-sender-can-still-learn)
- [Large letters and slow links](#large-letters-and-slow-links)
- [Returns](#returns)
- [Sizing the cache](#sizing-the-cache)
  - [Metrics](#metrics)
  - [Rows for the charges of the shares](#rows-for-the-charges-of-the-shares)

## The envelope cache

Every envelope is written to a cache of fixed size, reserved on disk at start, and only then is the sender answered, the same way whether the recipient's device is connected or not and whether the recipient blocks the sender. Connected devices get it as soon as it is stored and the others are woken then; the sender's answer does not wait for that.

## Shares of the cache

| Who | Most of the cache | Flag |
|---|---|---|
| One sender address | 1/20, in any 7 days | `-sender-share` |
| One other post office, with all its subdomains | 1/4, in any 7 days | `-domain-share` |
| All other post offices together | 3/4, held | `-remote-share` |
| All old email together | as one other post office, for the 3 days it is kept | `-domain-share` |

A letter counts against the shares until its 7 days have passed, picked up or not, so that no answer shows when a recipient picks up or whom they block.

How old email divides its share among addresses and senders is on [Limits](limits.md#old-email).

- A full share answers `503` with a `Retry-After` at the end of its oldest letters' 7 days.
- A full cache answers `503` with a `Retry-After` at the next full hour, when the space letters left during the hour before counts as free again.

The sender's app holds the letter and retries.

## Letters sent again

The office remembers each letter it accepted or passed on for those 7 days, under a keyed hash of its sender and the SHA-256 of the envelope alone, and nothing else. A letter sent again after a lost answer is accepted before its body is read, one step after its headers ([The answer step](#the-answer-step)), without counting against any share and without being stored again. Copies of one letter sent at once wait for the first and are answered with it.

## The answer step

Every request that writes to the database, from a device or another post office, is answered on a step, whatever the answer. These are letters, uploads, deliveries, return notices, acknowledgements, prekeys and claims of them, blocks, address records, push handles, settings, reports, cosignatures and registrations. A requester cannot end its part where the step falls, so the office's other writes, a recipient's device included, do not show in when it is answered.

Nothing the office does with a request before its body has been read waits for the database writer, which devices' acknowledgements take as well: a letter's room is checked and reserved in memory and written together with the letter, and a request writes to the database only after its body has been read.

The step counts from the end of the last thing the requester could make take as long as it liked: the last byte of its body read, or the check of its headers if its body is not read, and after that:

- the fetch of its post office's descriptor to check its signature;
- the answer of the post office a letter or a prekey claim is passed on to (which the requester may run);
- the wait for another copy of the same letter;
- work that takes as long as what it sent is large: of a letter only the sync to disk, since a letter is checked as it arrives; checking a resumable upload as a whole when its last part arrives; checking the signatures of records and prekeys.

What comes after that takes no longer for anything the requester chose.

How long the step is:

- It is 100 ms, or twice the 99.9th percentile of the last hour's write times when that is longer. Only an hour with at least 1,000 writes raises it.
- A write's time runs from the moment it asks for the writer, its wait behind other writes included, to its commit. Emptying the database log, once a minute, counts as a write.
- It falls to what the busiest hour of the last 24 needed: a quiet night does not leave it below what the next busy hour needs, and one hard minute does not slow the answers for longer than about a day. It changes at most once an hour.
- It is at most 5 s. On a disk slower than that the office logs a warning once an hour, as the step no longer hides its writes.
- It is kept across restarts and shown as `dearpost_answer_step_seconds`.

The one answer off the step is `429` for too many requests in flight at once, given when the headers are checked. It counts only the requester's own device and address, its own post office, or, before it is authenticated, its own network ([Requests in flight](limits.md#requests-in-flight)).

Devices' acknowledgements are written in batches, so a device that is online takes the writer once per batch, not once per letter.

## What a sender can still learn

What a sender can still learn about a recipient is coarse and known:

- Several senders together that keep the whole cache, or the part for other post offices, exactly full see at each full hour whether letters left during the hour before, because the space letters leave counts as free again only then. On a small office with little other traffic, that tells them to the hour when a recipient they alone wrote to picked up, or that it blocks them. A larger cache makes this costlier ([Sizing the cache](#sizing-the-cache)).
- A letter of a blocked sender never comes back, while others do when no device of the recipient connected for 7 days. Somebody with a second address can learn of a block that way, from a person who was away with all devices for that whole week.
- A requester that claims a device's one-time prekeys faster than they last gets the device's last-resort prekey once they are spent, and one-time prekeys again once the device has connected and refilled them, so it learns when the device was online last. A device keeps about 10, and those its owner did not write to get 5 of them: together 3 an hour and 12 at once, one post office 1 an hour and 4 at once, one writer here 1 an hour and 2 at once. So another post office sees this about once in 5 hours, several together once in about 2.

All three come from the protocol's design (fixed shares with hourly credit, blocks without a word, and one-time prekeys for forward secrecy), not from timing. The answer step itself shows only the load of the whole office: it follows everyone's writes over an hour and changes at most once an hour.

## Large letters and slow links

Uploads can be resumed after a broken connection, and large envelopes are downloaded in ranges, so a 20 MiB letter gets through a 64 kbit/s link that breaks. An upload takes room in the cache part by part, as it arrives ([Letters, uploads and acknowledgements](limits.md#letters-uploads-and-acknowledgements)).

Stream messages go out in fragments of 2 KiB to devices that offer the `dearpost.1` WebSocket subprotocol, so their pings are answered on a slow link; other devices get each message in one frame. Envelopes over 64 KiB are listed on the stream and fetched in ranges.

## Returns

An envelope nobody picked up in 7 days is deleted, and the sender gets a notice with only the envelope id. The notice is queued in the same transaction that deletes the envelope and retried for 7 days, so a restart or an unreachable post office never loses it. Notices from other post offices are kept apart from the envelope cache, so a full cache still takes them. A notice for an address nobody has, or has any more, is taken, counted against the post office that sent it and remembered like any other, and then dropped: neither the answer nor what is left of its allowance says whether the address exists. One other post office can leave 1000 of them for a person at once.

## Sizing the cache

Make the cache (`-cache`) about 4 times what your busiest peer post office sends you in a week. A share counts every letter for its 7 days, even one picked up at once, so one other post office may send 1/4 of the cache per week; a smaller cache slows down a busy peer whose letters are read at once. The space letters leave counts as free again at the next full hour, so leave about an hour of all inbound traffic on top.

The share flags (`-sender-share`, `-domain-share`, `-remote-share`) stay as they are unless you know your peers. A large cache also makes one of the remaining signals costly: a group of senders that keeps a quiet office's cache full learns, to the hour, when letters leave it (PROTOCOL.md, section 13.4).

### Metrics

Two metrics show whether the size fits: `dearpost_cache_charged_bytes` (letters of the last 7 days, which the shares count) against `dearpost_cache_used_bytes` (what the cache holds now).

Refusals are counted by the limit that was hit in `dearpost_cache_refused_total`:

| Limit | Meaning |
|---|---|
| `sender`, `domain` | A share. A rising `domain` count with a cache far from full means a peer sends more than its share per week: grow the cache. |
| `remote`, `total` | The cache is full: grow it. |
| `physical` | Free blocks still waiting for readers. It should stay near zero. |

`dearpost_cache_repeat_tags` counts the letters remembered for retries, by class:

- senders of this office: up to one per two 4 KiB blocks of the cache;
- other post offices: one per block;
- their return notices: one per four blocks.

The bound of each class is at least 65,536 tags. A tag takes about 190 bytes of the database, so the tags take at most about 8% of the cache. Each sender, other post office or notifying office keeps at most what its share lets it send in 7 days; over that, or over its class's bound, its own oldest tags go first, so one party's flood pushes out only its own. `dearpost_cache_repeat_tags_evicted_total` should stay at zero, otherwise the cache is too small for the number of letters or someone floods it with tiny ones.

### Rows for the charges of the shares

The charges of the shares take one database row per party and per hour in which they end. The parties are:

- each address and each domain of this office;
- the total;
- per other post office: its domain, its return notices, and 64 buckets that its senders fall into by a keyed hash.

The senders of another post office in one bucket share one sender's share: a sender that fills its bucket holds back the others in it (about 1/64 of that office's senders), within that office's domain share.

However many post offices send, the parties of other post offices charged under their own names are bounded by the cache: per 4 KiB block of it, 1/256 bucket (at least 1,024) and 1/4096 domain and post office with return notices (at least 256 each). A party past its bound is charged in one of 64 overflow groups of its class, chosen by a keyed hash, and shares the group's share until a place frees, which happens when a party's last charge ends.

So the charges take at most (addresses + own domains + 1 + buckets + 64 + 2 × (domains + 64)) × 169 rows of about 88 bytes: for the default 5 GiB cache, about (addresses + own domains + 5,953) × 169 rows, at most about 90 MiB (1/60 of the cache) plus about 15 KiB per own address; for the smallest cache about 26 MiB. The bounds are far above the post offices that write to an office in a week, so an honest peer lands in an overflow group only during a flood of new domains.
