# Data, backups, upgrades and restores

What the data directory holds, what to back up and what never to back up, how upgrades change the database, and how to restore an office or go back to an older release.

- [The data directory](#the-data-directory)
- [Backups](#backups)
- [What the limits keep](#what-the-limits-keep)
- [The most one person stores](#the-most-one-person-stores)
- [Upgrades](#upgrades)
- [Going back to an older release](#going-back-to-an-older-release)
- [Restoring](#restoring)
- [Durability and lost files](#durability-and-lost-files)

## The data directory

The data directory (`-data`) holds `domain.key`, `registration.key`, `vrf.key`, `office.secret`, `kt-head`, `issued-names`, `postoffice.db`, `hash.key` and `cache.area` (or `-cache-path`).

| Files | Backup |
|---|---|
| `domain.key`, `domain.key.change` if there is one ([Domain keys](federation.md#replacing-the-domain-key)), `registration.key`, `vrf.key`, `office.secret` | Once, and after each change. |
| `postoffice.db` | Regularly, for example every day, with `postoffice backup` ([Backups](#backups)). |
| `cache.area`, `hash.key` | Never. |
| `kt-head` | Never restore it from a backup. |
| `issued-names` | Together with the database, and as often as you like: it only grows, by 64 bytes a name, and any copy of it is good. |

Without `registration.key` the office no longer recognises the accounts addresses were registered with, and a new `vrf.key` needs a new generation of the key transparency log ([Key transparency](key-transparency.md#keys-and-files)).

## What the limits keep

The limits of an account ([Limits](limits.md#what-a-person-has-and-when-more-comes-back)) come back, so the database keeps when something was used, under the keyed hash of the Apple or Google account, and forgets it once it counts for nothing:

| Table | What | How long |
|---|---|---|
| `reg_address_accounts` | The account each person registered with, and which limit the address counts against. | While the person has an address here or left one here. |
| `reg_places_freed` | For each address deleted or left for another office: when, and when its place comes back. Not which address. | 365 days. |
| `address_deletions` | For a deletion that waits: when it was asked for, when it happens and when the place comes back. | Until it happens or is cancelled. |
| `address_changes` | For each change to a new name: when, whether to a name on a domain the person hosted, and when the next ones come. Not the names. For a person without an account, under their first address here. | 365 days. |
| `reg_name_grants` | For an open grant of a name: whether it passes the limits. | Until it is used or expires. |
| `reg_hosted_addresses` | For each address on a hosted domain: which owner gave it out, when it was closed, and whether a change of it, once closed, did not count. | Until the address is deleted. When the owner deletes their own address, a random name takes its place here. |

Backups hold these tables, so a restored office goes on counting.

## The most one person stores

Besides letters, which are in the envelope cache with its fixed size, the database of a person is bounded by the limits of an address ([Limits](limits.md#what-an-address-holds)):

| What | With three devices | At most |
|---|---|---|
| The current record | 28 KB | 0.69 MB |
| Its versions of the last 30 days | 28 KB for each change | 25 MB, and 1.4 MB for each rebind, one a week |
| Prekeys, up to 200 for a device | 0.3 MB, as apps keep about 20 | 30 MB with 32 devices |
| Blocks | 130 bytes each | 1.3 MB |

So a person who tries takes about 57 MB and a rebind's 7 MB for as long as they go on, and an ordinary one less than 1 MB. An account has 3 addresses at a time, and 10 on domains it hosts.

## Backups

```bash
./postoffice backup /backup/postoffice-$(date +%F).db -data ./data
```

It works while the office runs, writes a new file that only its owner can read, and checks it.

Do not back up `postoffice.db` itself: a copy of a running office's database can be inconsistent, and it holds what the office forgets after delivery. The backup leaves that out: waiting letters, returns, reports, uploads, push signals and everything else that says who wrote to whom. It also leaves out the one-time prekeys, which must never be handed out twice. So letters that waited for pickup when a server was lost are lost with it, and their senders are not told.

One thing in a backup does say something about two people: the blocks. For each address the backup holds the SHA-256 of every sender it blocked. That is no secret to somebody who has the file and can guess the blocked address: they can hash it and look. Without the blocks a restored office would let everybody through again whom people have blocked, so they stay. Encrypt the backups, and keep them where only you can read them.

A backup still holds the addresses that their people deleted after it was taken, and a restore brings them back: keep backups for days, not for years.

## Upgrades

The office creates `postoffice.db` at its first start and migrates it at every start. Each migration runs once in its own transaction, and the database keeps the SHA-256 of every migration it applied. Migrations are named `0001_initial`, then a block of a hundred per feature:

| Migrations | Feature |
|---|---|
| `0200` | Key transparency |
| `0300` | Registration |
| `0400` | Push |
| `0501` to `0508` | The envelope cache |
| `0600` | Old email |
| `0700` | Prekey order |
| `0800` | Domain keys of other post offices |
| `0900` | Changing and deleting addresses, and their limits |
| `1000` | Notices |

The office refuses to start on a database with a migration it does not know, which a newer version wrote, or with one that differs from its own: it never reads tables it does not understand.

`0902_limits_come_back` replaces the numbers of addresses and changes ever used, which only grew, by the tables [above](#what-the-limits-keep). Nobody loses anything by it: places of addresses deleted before it count as returned, changes made before it as long past, and a deletion that waits gives its place back when it happens.

`1000_push_notices` puts the time of a [notice](push-gateway.md#notices) on the letters and rebind alerts that wait at that moment. A letter that has already waited longer than a day is due at once, so the first start after this upgrade may give one notice to each person who has been away.

The table `directory` is there only at an office that holds the [post office directory](deploy.md#confirming-the-post-office-directory). It belongs to no migration, so a release that does not know it still starts on the database and leaves the table alone. Only the `postoffice backup` of such a release refuses it. Make the backup with the newer program then, or delete the table with `DROP TABLE directory` while the office is stopped: a newer release reads the directory from its file again.

Upgrades change the database in place, and the cache migrations cannot be undone. Before an upgrade, stop the office and keep a plain copy of `postoffice.db`, which is complete only while the office is stopped.

## Going back to an older release

To go back to the older release, put the copy taken before the upgrade back as [Restoring](#restoring) says, and delete `cache.area`. The letters the copy knows are returned to their senders as `lost`, and their apps send them again. Delete the copy within a few days, since it holds what the office forgets.

## Restoring

To restore:

1. Stop the office.
2. Put the backup or the copy in place of `postoffice.db`, and delete `postoffice.db-wal` and `postoffice.db-shm`. Leave `issued-names` as it is. On a new server, put the keys and the newest copy of `issued-names` beside the database.
3. Start the office once with `-restored` and a new generation of the key transparency log (`-kt-new-generation`, see [Starting a new generation](key-transparency.md#starting-a-new-generation)), since the log has published heads the backup does not have.

`-restored` deletes all one-time prekeys, so that none goes out a second time; devices upload new ones as they connect. It also marks every name in `issued-names` as taken. A name given out after the backup was made is lost to its person, whose address the backup does not know, but nobody else gets it, and with it their letters. The list holds two hashes a name, as the database does. Other changes since the backup, such as a device revoked, come back from the apps of the people: they keep the newest record of the address and ask to upload it again.

Do the same after any other way back, such as a snapshot of the whole server.

## Durability and lost files

- Accepted envelopes survive a power cut: commits reach the disk before the office answers. Letters, acknowledgements and prekeys that arrive together share one flush of the disk; everything else, above all the key transparency log, has its own. If a flush ever fails, the office takes no more writes until it is restarted, `/readyz` answers 503, and nothing it answered is lost. On macOS this takes `F_FULLFSYNC`, which the office uses; macOS is still meant for development, Linux for production. Other systems are refused at start, because the cache cannot be reserved there.
- The cache file holds only sealed bodies, each under its own key that lives in the database. If the file is lost, the office starts with an empty cache and the senders of the lost letters get a return and send again.
- `hash.key` (mode 0600, next to the database) keys the hashes under which the office keeps charges, repeat tags and finished uploads, so that a copy of the database alone cannot test them against addresses. Leave it out of backups. If it is lost, the office makes a new one: shares start empty, letters sent before are no longer recognised as repeats, and nothing else changes.
- Two offices cannot share one database: the second refuses to start, even with another `-cache-path`.
