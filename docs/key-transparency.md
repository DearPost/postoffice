# Key transparency

The office's public log of address records (protocol section 16): how it is kept, its size, the witnesses that cosign it, its metrics, and how to start a new generation of it after a restore or damage.

- [How the log works](#how-the-log-works)
- [Keys and files](#keys-and-files)
- [Size](#size)
- [Witnesses](#witnesses)
  - [Setting up witnesses](#setting-up-witnesses)
  - [Running a witness](#running-a-witness)
  - [Witness reports](#witness-reports)
- [Metrics](#metrics)
- [Starting a new generation](#starting-a-new-generation)
- [Losing the database](#losing-the-database)

## How the log works

Every version of every address record goes into a public log, a sparse Merkle tree keyed by a VRF of the address, with a signed head every hour. Every lookup and prekey claim carries a proof. A new version enters the log in the transaction that stores it and is answered at once with a signed promise. The tree is updated in O(log n) per change and kept in SQLite; the published one is also held in memory for the proofs, about 130 bytes per address. The log is always on.

At most 6 versions of an address wait for the log, one for each of the next epochs. The last place is only for a change that secures the address, and devices that add themselves leave two: a revocation never waits for more than one epoch ([Limits](limits.md#the-owner-always-gets-through)).

An owner's device asks for the versions of the last 30 days (`/v0/kt/history/{address}`) every day, with the version it checked last, so the answer usually holds none. A new device asks for all of them. The office sends them in one answer, reading one record at a time, and keeps at most 24 MiB of them for a person, since apps refuse an answer of more than 33 MiB.

The flags are in [Configuration](configuration.md#key-transparency).

## Keys and files

The office keeps its log in `postoffice.db` and signs it with `domain.key` and `vrf.key`. Keep both keys: a new `vrf.key` needs a new generation of the log ([Starting a new generation](#starting-a-new-generation)), which every client and witness sees.

`kt-head` records the last head the office signed, outside the database. If the database comes back from a backup that lacks it, the office notices even without witnesses and publishes nothing until a new generation. Restoring `kt-head` together with an old database would hide that, so leave it out of restores.

## Size

Measured with one million addresses (`DEARPOST_KT_STORAGE_N=1000000 go test -run TestKTStorage -v ./internal/office`): the tree takes 167 bytes per address, each change 117 bytes and the record it replaced for 30 days, and 478 bytes of witness update for 8 days. Heads take about 1.1 MB per year.

## Witnesses

The office can audit and cosign the heads of other offices' logs, and asks its own witnesses to cosign each head. A witness that sees two heads for one epoch, or a log that withholds an update, keeps a record and cosigns nothing further.

A post office in the directory needs at least one witness, never itself. Clients require cosignatures from a strict majority of the witnesses the directory lists for it:

| Witnesses listed | Cosignatures required |
|---|---|
| 1 | 1 |
| 2 or 3 | 2 |
| 4 or 5 | 3 |

Use at least 3, each on a server of its own: with fewer, clients accept no new heads of the office while one witness is away, from about two hours after it went. Witnesses protect against a break-in on your post office: give their servers separate credentials.

### Setting up witnesses

Agree with the operators of the witnesses, list them in `-kt-witnesses` as the directory lists them, and ask them to add your primary domain to their `-kt-witness-for`. A witness that is a post office cosigns under its primary domain. Only your witnesses may fetch your updates, within 1 GiB per witness and hour.

### Running a witness

As a witness, the office checks that a cosign request names it in its path and carries the log's signature, which covers the path and the body's SHA-256 (`DearPost-Body-SHA256`), before it reads the body.

- Requests that fail are limited per network in memory. Each takes a token before its signature is verified and gets it back if it passes, so a network past its budget is refused before the signature is verified or any descriptor fetched, however many requests it sends at once.
- A failed signature fetches the log's descriptor again at most once a minute and one fetch at a time. How long a descriptor is held while fetches fail is on [Descriptors of other post offices](federation.md#descriptors-of-other-post-offices).
- It holds at most 2 updates per log, 2 per sending network and 8 in all in memory at once, and asks for the rest again later.
- A body that takes longer than 30 seconds plus its length at 16 KiB/s is cut off and answered 408 `slow-upload` (`dearpost_kt_cosign_slow`).
- While it fetches and audits the epochs of a log it missed, it answers that log's requests `kt-behind` at once, before it reads their bodies. The log's office asks again within a minute.
- It forgets what it kept of an old generation in the same transaction that stores the first head of the new one, so a crash in between loses neither.

### Witness reports

The witness's report on a log, `/v0/kt/witness/{log}`, is signed with `domain.key` and carries the heads the log signed around any stall it found. Owners' devices fetch it a few times a day at most, and only while their checks of their own office fail: when the office cannot be reached, and when the checks have failed for two days.

The office makes each report at most once a minute and serves it under a limit per network in memory: an IPv4 address or an IPv6 /64, no wider, so that a host outside the device's address (IPv4) or /64 (IPv6) cannot use up the device's share. There is no limit on all networks together, so that no network can make the office refuse another. Beyond the limit the office answers 429, which a device takes as no answer and asks again 5 hours later.

## Metrics

`/metrics` on `-metrics-listen` also has these gauges. None names an address.

| Metric | Meaning |
|---|---|
| `dearpost_kt_refused_writes` | Record changes refused because they do not continue the log. Any value above 0 needs a repair. |
| `dearpost_kt_stuck_versions` | Stored record versions that could not enter the log. Any value above 0 needs a repair. |
| `dearpost_kt_behind` | 1 while a witness, or `kt-head`, holds a head of this log that the database does not have. The office publishes nothing meanwhile. |
| `dearpost_kt_log_full` | Changes refused because every epoch the log may assign was full. Clients retry by themselves. |
| `dearpost_kt_stalled_logs` | Logs this office witnesses that withhold an update. Tell their operators. |
| `dearpost_kt_stalled_restarts` | New generations that logs this office witnesses started while they withheld an update, kept for a year. Anyone can read the details at `/v0/kt/witness/{log}`; the directory maintainers do. |
| `dearpost_kt_published_epoch`, `dearpost_kt_latest_cosignatures`, `dearpost_kt_generation` | The latest published epoch, its cosignatures and the generation of the log. |
| `dearpost_kt_cosign_slow` | Cosign requests to this office as a witness whose body came too slowly. A rising value from one log's office points to its network or an attack. |

The same events are logged, without addresses.

## Starting a new generation

A log must never publish heads that contradict heads it published before. Start a new generation:

- when the office was restored from a backup older than its last published head (`dearpost_kt_behind` is 1, and the log says so);
- when the log is damaged (`dearpost_kt_refused_writes` or `dearpost_kt_stuck_versions` above 0);
- when `vrf.key` is lost or must be replaced (the office refuses to start with a `vrf.key` that does not belong to its log).

Every client and witness sees the new generation. Contacts whose apps had verified a version of an address that the restored database no longer has are asked to confirm it, as after a key change. So start a generation only when the log needs one.

1. Stop the office. Keep `domain.key`, `vrf.key`, `kt-head` and the database.
2. Look up the current generation: `dearpost_kt_generation`, or `kt_generation` in `/.well-known/dearpost?domain=<primary domain>` (absent means 0).
3. Start the office once with `-kt-new-generation=<current + 1>`.
   - If the database is from before the last generation started, the office names the number to use instead: a generation is higher than any the office published.
   - It refuses to start one while the clock is behind its last head.
   - It puts every existing address, at its current version, into the tree of epoch 0 of the new generation before it serves anyone; this took under 3 minutes for one million addresses in our measurement. If it is interrupted, it starts over at the next start.
   - It asks the witnesses to cosign the head of epoch 0 within seconds after all of them answered the start check, which waits up to an hour for one that is away. Until a majority has cosigned, letters to a listed office wait in the apps and then go out by themselves.
4. Remove the flag. The office refuses to start while it is still set and the log is already in that generation, so that a later restart cannot start yet another one.

## Losing the database

If `postoffice.db` is lost but the keys survive, the log under those keys has published heads that a new empty log would contradict. The office therefore refuses to start an empty database without `-kt-new-generation`.

- When `kt-head` survived, the office names the generation to start (one above the last it signed).
- When `kt-head` is gone too, the database tells. It is bound to the VRF key its log was started with (by the key's SHA-256, in `postoffice.db`). A database that is bound to no key, such as a new one or a backup from before the office ran key transparency, or to another key, does not start a log under the `vrf.key` there. File times play no part, so copies and restores that keep or reset them change nothing. The office then asks for the last generation plus one: the generation of the head in your witnesses' reports at `/v0/kt/witness/{log}`, or the last value of `dearpost_kt_generation` you recorded.

Start it once with that flag, then remove the flag. Accounts are gone with the database, so their owners register again; clients see the new generation.

An office that never published anything can instead start over in generation 0 with a new `vrf.key`.
