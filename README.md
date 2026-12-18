# DearPost post office

A post office for [DearPost](https://dearpost.app): calm, end-to-end encrypted mail for the people you care about. Anyone can run a post office on their own domain; post offices exchange letters over HTTPS ([protocol](https://github.com/DearPost/protocol)).

A post office never sees the text of a letter. It keeps public keys and addresses, holds sealed envelopes until the recipient's devices pick them up (at most 7 days), and then deletes them. It keeps no sent mail, no read status, no delivery schedule and no IP logs.

## What it does

- Addresses on one or more domains, with signed address records and device certificates.
- One-time prekeys: each is handed out once and deleted, for forward secrecy.
- Envelopes: passed straight to a connected device without touching the disk, otherwise kept in a bounded cache. A full cache answers `503 Retry-After`; the sender's app holds the letter and retries.
- Returns: an envelope nobody picked up in 7 days is deleted, and the sender gets a notice with only the envelope id.
- Federation with other post offices: discovery by `_dearpost._tcp` SRV record or `/.well-known/dearpost`, requests signed with the domain key (Ed25519 + ML-DSA-65), trust on first use for domain keys.
- Attested registration: only the office's own app on a real device (App Attest on iPhone and Mac, Play Integrity on Android), signed in with Apple or Google. The office keeps only a keyed hash of the account and counts the addresses ever issued to it (3 by default); an optional per-device limit uses DeviceCheck and Play device recall bits and learns nothing about the person. A device is counted only once its address is created. Device recall is open only to eligible apps and is not evaluated for every device; Android devices without it are limited by the account limit, device integrity and recent device activity, and counted only in aggregate (`Office.RegistrationStats`, logged hourly). The DeviceCheck token is bound into the App Attest client data, so a token from another device cannot be swapped in. The device limit is a bound, not an exact count: at most 2 registrations per network (an IPv4 address or an IPv6 /64) are in flight at once (a request counts only once its body has arrived, within 30 seconds plus its length at 4 KB/s, at most 10 minutes), and on iPhone and Mac the bits are read again just before the new count is written. Registrations that still race read the same count, so one device gets at most the limit times its registrations in flight at once (with a limit of 3: 6 addresses from one network, 12 from two at once), each 3 of them on their own Apple or Google account. The account limit is exact. Until a request is signed in and attested, the only name it can be refused is one a public rule reserves (`409 name-reserved`): a request for an issued name, a look-alike of one, a name listed in the reserved file and a free name get the same answers. After that, the first three get one answer, `409 name-taken`, with the same status, body and headers after the same work. An account refused 20 names within a day gets `429 rate-limited` for every name until the day is over, so it cannot sweep a list of names. A register request is refused (`403 request-expired`, with the office's time in the body) if its device's `active_from` is more than 15 minutes old, the 10 minutes a challenge lives plus the clock skew, in every registration mode, checked again just before the address is stored: a request held up on the way never creates an address after the app has given up on it and dropped its keys, which would take the name forever and use up one of the account's places. Apps take `active_from` from the office's clock (the challenge, or the `Date` header, which the office sets from its own clock), so a device clock that is off does not matter. The same bytes sent again get `201` however late; a request built again after the app lost them, whose record says what the stored one says under the same identity key, gets `201` with the stored record and changes nothing, except on a closed office.
- Rebinding an address after its owner lost every device: only the registration account can ask, the new identity waits 7 days, the old devices are alerted at once and can cancel, and letters sealed to the old keys never reach the new one (`409 stale-record` makes the sender seal again). Rebinds work with registration closed. A rebind tells nothing about an address to anyone but its account: a missing address, one without an account and one with another account get the same `403`, and only after the sign-in matches does the office say more or check the app with Apple or Google. Rebinds are limited per network and per /24 and /48, on a budget of their own.
- Domains hosted for their owners: a TXT ownership record and an SRV record are enough, no web server on the domain. The office rechecks them daily and suspends a domain whose records are gone for 3 days. A suspended domain passes to another owner only after the office has found that owner's records in place in every 6-hour slot of 72 hours, at a random time of each slot that it picks, the slots starting at a random time that nobody is shown; a failure starts again, and checks the claimant asks for do not count. The previous owner's addresses are then closed: senders get `410 address-closed` (never "ordinary email"), letters waiting for them come back as `closed`, and their devices may leave a signed move pointer for 30 days, which senders get until 90 days after the closure. If the domain comes back to its previous owner, their addresses are served again. Only answers validated by DNSSEC through the office's own resolver, and shown to be what the zone's own name servers serve at that moment, count toward a suspension or a takeover (see [Resolver for domain checks](#resolver-for-domain-checks)), so a domain whose zone is not signed is never suspended or passed to another owner. The owner's devices are alerted at once when the domain is suspended, when another owner's records begin to check out for it and when it passes, and the owner's domain status lists the records of other claims published for the domain.
- Blocks, rate limits that people never reach, reserved names and look-alikes of them, names never reused.

Not yet: key transparency (specified in PROTOCOL.md section 16), the push gateway client, receiving ordinary email over LMTP.

## Run

```bash
go build ./cmd/postoffice
./postoffice -domains example.org -api https://post.example.org -data ./data -cache 5GiB
```

| Flag | Meaning |
|---|---|
| `-domains` | Served domains, comma-separated. The first one is primary. |
| `-api` | Public base URL of this office. |
| `-listen` | HTTP address behind a reverse proxy (default `:8080`). |
| `-acme` | Serve HTTPS on :443 with Let's Encrypt instead. |
| `-data` | Data directory: `domain.key`, `registration.key` and `postoffice.db`. Back up both keys; never back up the cache. Without `registration.key` the office no longer recognises the accounts addresses were registered with. |
| `-cache` | Size of the envelope cache. The office never stores more. |
| `-registration` | `attested` (default), `closed` or `open`. Attested registration needs the app credentials below; an office without its own app uses `closed`. Open registration is for tests and private offices only. A closed office with the app credentials still serves rebinds. |
| `-reserved-file` | Extra reserved names and people's names on the office's own domains, see [Reserved names file](#reserved-names-file). |
| `-peer domain=url` | Reach another office at a fixed URL (tests, private networks). |
| `-trusted-proxies` | Addresses or prefixes of reverse proxies whose `X-Forwarded-For` is believed for per-network limits. |
| `-max-addresses-per-account` | Addresses ever issued to one Apple or Google account (default 3). |
| `-device-limit`, `-device-window` | Registrations per device within the window (0 to 3, default 0 for no limit; default window 1 year). On iPhone and Mac it needs DeviceCheck. |
| `-apple-team-id`, `-apple-bundle-id` | The iPhone app, for App Attest and Sign in with Apple. |
| `-apple-mac-signing-id` | Signing identifier of the Mac app, which must differ from the bundle id. App Attest on a Mac uses it, and its attestations must carry the key policy of a Mac with System Integrity Protection and full security. In App Store Connect, turn off "iPhone and iPad Apps on Apple Silicon Macs" for the iPhone app, so Mac users install the Mac app. |
| `-app-attest-allow-unknown-key-policies` | Switch off the Mac check of the iPhone app (see below). Off by default. |
| `-apple-sign-in-audiences` | Client ids accepted in Sign in with Apple tokens (default: the bundle id and the Mac signing id). |
| `-app-attest-env` | `production` (default) or `development`. |
| `-app-attest-categories`, `-app-attest-min-version` | Accepted App Attest validation categories (default: App Store and TestFlight) and the oldest accepted app version. |
| `-devicecheck-key`, `-devicecheck-key-id` | DeviceCheck key (.p8) for the device limit on iPhone and Mac. |
| `-google-client-ids` | Client ids accepted in Sign in with Google tokens. |
| `-play-package`, `-play-cert-digests`, `-play-service-account` | The Android app, the SHA-256 digests of its signing certificates and a service account key allowed to decode Play Integrity tokens. |
| `-play-require-licensed` | Refuse Android installs that did not come from Google Play. |
| `-max-hosted-domains`, `-max-hosted-addresses` | Domains one address may host (default 3) and addresses per hosted domain (default 1000). |
| `-dns-resolver` | The counting resolver, set up as in [Resolver for domain checks](#resolver-for-domain-checks): `host[:port]` (UDP, TCP when truncated) or `tls://host[:port]` (DNS over TLS). It must recurse from the root itself: no forwarders, no forward or static-stub zones, never the host's resolver. Its AD bit and its TTLs are believed, so a plaintext resolver must be on this host (a loopback address or `localhost`), and `tls://` may only lead to a resolver you run, never a public one. Inside Docker, `127.0.0.11` is Docker's embedded DNS, which forwards in plaintext to the host's resolvers: the office refuses it unless `-dns-resolver-insecure` is set. Without it, hosted domains are activated, but never suspended, brought back by the office's checks or passed to another owner. |
| `-dns-resolver-insecure` | Allow a `-dns-resolver` reached in plaintext over the network. Anyone on that path can then make a hosted domain be suspended or pass to another owner; the office warns at start. |
| `-dns-resolver-broken-name` | A name whose DNSSEC signatures are deliberately broken, for the probe of the counting resolver (default `dnssec-failed.org`). If it ever stops being broken, no check counts until another such name is set. |
| `-dns-lookup-resolver` | The lookup resolver: `host[:port]` or `tls://host[:port]`, and it may be reached in plaintext. By default the system resolver. It must not be the same server as `-dns-resolver` (compared after normalising the host and the port); the office also warns at start if `/etc/resolv.conf` names the counting resolver. |

Every flag can also be set with an environment variable, for example `DEARPOST_DOMAINS`.

App Attest keys are judged by what Apple signs into the attestation, not by the app identifier the client names. The key policy of a Mac with System Integrity Protection and full security passes under both identifiers. Under the iPhone app's identifier the office also accepts the key policy of iPhone keys (as in Apple's sample attestation) or none (older systems), and refuses any other policy and any key whose attestation names macOS without the Mac policy, so a Mac without System Integrity Protection cannot register as the iPhone or iPad app (an iPad app on a Mac, a Catalyst build, a decrypted copy). Before launch, check real attestations of iPhone, iPad, the iPad app on a Mac, the Mac app and a Catalyst build against this rule, and of Macs on older macOS versions with System Integrity Protection turned off: if such a Mac attests with neither a key policy nor an OS name, it passes as an older iPhone. The office counts the policies it does not recognise (`unknown_key_policies` in the hourly `registration` log line, `Office.RegistrationStats`) and, separately, keys with neither a policy nor an OS name (`bare_app_attest_keys`); if real devices show up among the unknown ones, `-app-attest-allow-unknown-key-policies` switches the extra rule off while it is fixed.

For a domain to point at this office, publish either `_dearpost._tcp.<domain>` SRV to the office host, or serve `/.well-known/dearpost` on the domain itself (the office answers it at `/.well-known/dearpost?domain=<domain>`). A domain hosted for someone with an address here is added from the app (`/v0/domains`, PROTOCOL.md section 5.3), which shows the TXT and SRV records to publish.

Behind a reverse proxy, pass through `/.well-known/dearpost` and `/v0/`, and allow WebSocket upgrades on `/v0/stream`. Turn off access logs for the office.

An office upgraded from a version without look-alike skeletons stores them in the background at the first start (about 40 seconds per million addresses on a laptop); until then registration answers `503 unavailable` with `Retry-After`.

## Reserved names file

`-reserved-file` adds names the office's own domains never give out, on top of the built-in ones. It never applies to domains the office hosts for their owners. A name it reserves is refused only to a signed-in, attested request, exactly as an issued name is (`409 name-taken`, see Attested registration above), so nothing tells that a name is listed.

The file is local configuration of the operator: it may hold the names of real people, so keep it out of repositories, images and backups shared with others. The office reads it once at start, so a restart picks up changes. A line it cannot read stops the office with the file's name and the line's number; it never runs on part of the file.

Each line is one of:

- empty, or a comment starting with `#`;
- `name` or `name@domain`: one name, for example a mailbox on a mail server in front of the office. The domain is ignored;
- `person: GIVEN1 GIVEN2 ... | FAMILY1 FAMILY2 ...`: one person, with the spellings of their given names before `|` and of their family names after it (transliterations, diminutives, feminine forms). An office with `-registration open` refuses to start with person lines: it has no account to limit refused names by, so anyone could learn the people listed by trying names. List people only with `attested` or `closed` registration.

Names and spellings use letters `a-z`, digits, `.`, `-` and `_`, and have 1 to 32 characters once folded. Upper case is read as lower case. A byte order mark at the start of the file is ignored.

A person line reserves only the main forms of the person's name: each given name G and each family name F alone, G+F and F+G, and I+F and F+I, where I is the first letter of a given name. `person: ivan | sidorov` reserves `ivan`, `sidorov`, `ivan.sidorov`, `sidorov_ivan`, `isidorov`, `i.sidorov` and `sidorov.i`. Names are compared after the folding every reserved name gets: separators dropped, `0`, `1`, `3`, `4`, `5`, `7` read as `o`, `l`, `e`, `a`, `s`, `t`, `i` as `l` and `rn` as `m`, so `iv4n.sidorov` is reserved too.

A form with an initial counts only when the name is written with one. I+F needs a letter first: `isidorov` and `i.sidorov` are reserved, `1sidorov` is not. F+I needs a separator and then a letter at the end: `sidorov.i`, `sidorov_i` and `sidorov-i` are reserved, but `sidorovi`, `sidorov1` and `sidorov.1` are not. A family name with one more letter is often a name of its own (`volkova`, `belovs`), and a digit is how a namesake makes a name their own. The initial is compared as written: `i` and `l` look alike, but for Igor Zubov `i.zubov` is reserved and `l.zubov`, `lzubov` and `zubov.l` stay free for a namesake whose name starts with L. Only `rn` counts as `m`: for Maria Novak, `rn.novak` and `novak.rn` are reserved as well as `m.novak` and `novak.m`. To keep such a form, list it as a name line.

Every other name stays free, so namesakes and strangers keep theirs: `ivan.sidorov2`, `real.ivan.sidorov`, `iv.sidorov`, `ivan.s`, `siddorov`, `anna.sidorova`. List any other form you want to keep as a name line.

A person with G given names, I different initials and F family names makes 2·G·F + 2·I·F + G + F forms; the office refuses a file whose people make more than 1,000,000 together. Forms are kept as 8-byte hashes, and a check is a few lookups however many people are listed: 2 people with 15 given and 10 family spellings each make under 800 forms, about 6 KB.

### How a listed person gets their own address

The file refuses a listed person their own name as well. To let them register it, run on the office's host when the person is ready to register, with the app at hand:

```bash
postoffice grant-name marta.kolar@writeme.here
```

The command prints until when the grant lasts, a one-time code, and a registration link that carries the address and the code:

```
Code: 3q2-7wAAAAAAAAAAAAAAAA
Link: https://dearpost.app/register#name=marta.kolar%40writeme.here&grant=3q2-7wAAAAAAAAAAAAAAAA
```

Give the link to the person, privately. It opens the DearPost app, which registers the address with the code in the request's `grant` (PROTOCOL.md, section 9.1). The address and the code are in the link's fragment, after `#`, which a browser never sends to a web server, so they appear in no server's log.

Only a registration of exactly that address that carries the code passes the reserved file, once, within the time given: 10 minutes unless `-for` says otherwise, at most 7 days. Keep the window short: a grant made only when it is about to be used leaves nothing waiting. Anyone else who asks for the name meanwhile is refused it as before. The public name rules and the account, device and refusal limits still apply. Running the command again for the same address makes a new code and voids the one before. A name without `@domain` is on the first of `-domains`. The command writes the grant to the office's database in `-data` (`DEARPOST_DATA`) and needs the office's `registration.key` there; the office may be running. In Docker, run it in the office's container: `docker exec CONTAINER /postoffice grant-name ...`. The registration uses the grant up, and an unused grant expires. The office keeps only keyed hashes of the address and of the code, and its log says only that a grant was used, never the name or the code.

## Resolver for domain checks

Hosted domains (PROTOCOL.md section 5.3) are checked through two resolvers.

The **counting resolver** (`-dns-resolver`) answers the only checks that can suspend a domain, bring it back or pass it to another owner: the office's own scheduled checks of a domain it serves or has suspended, and of the claims that wait for a suspended domain. Each of these answers must come from the domain's name servers at the moment of the check. It must never come from a cache that someone else's lookup could have filled: whoever makes a resolver look up a name picks the moment it fetches the record, and can keep a record of theirs in the zone for just that moment. A claimant can do that by pointing the TXT name of a domain of their own at the victim's through a chain of CNAMEs and asking for a check of it, or by answering slowly so that the office gives up while the resolver goes on; a mail server's spam filter looks up names from any mail it receives. So the counting resolver validates DNSSEC and keeps nothing in its cache, and every answer it gives has a TTL of 0. It recurses from the root itself: no `forwarders`, no `forward` or `static-stub` zones, never the host's resolver. It serves the office alone, on the office's loopback, and must not be the resolver of the host, of the container or of a mail server.

**Fresh answers.** A resolver that forwards to another resolver with a cache answers from that cache with a TTL of 0; nothing in its answer shows it. So the office does not take a TTL of 0 as proof: an answer counts only if it is fresh, that is, record for record what the zone's authoritative name servers serve right then. The office asks them itself, after the resolver answers: it walks from the root servers down the referrals to the zone (over TCP, with no cache, following only referrals that go down toward the name, at most 12 referrals and 40 queries a lookup and 3 seconds a query; a server that has not answered within a second does not hold the walk up, as the next one is asked meanwhile, and when none of the name servers given with addresses answers, those given without are looked up and asked) and compares the resolver's answer with theirs: the same chain of CNAMEs and the same records. Two answers that both find no records are the same, NXDOMAIN and NODATA alike, as a zone signed with compact denial of existence (Cloudflare's, for one) answers BIND, which sets the DO bit, NODATA where it answers the walk NXDOMAIN. BIND still does the DNSSEC validation; the walk only shows that what it validated is still what the zone serves. So a record someone kept in a zone for a minute, while they had a cache somewhere on the resolver's path fetch it, counts for nothing once it is gone from the zone, and an answer that differs from the zone's, or that the zone's servers do not confirm, neither passes a claimant nor fails an owner. A check that brings a suspended domain back needs fresh answers but not validated ones: it takes the domain from no one. The walk asks over TCP only, so the office needs outbound TCP to port 53 of the root servers and of the zones' name servers. A zone whose name servers do not answer over TCP (RFC 7766 requires them to) never counts: its domain is never suspended, brought back by the office's own checks or passed to another owner, and its checks are put off and back off (below).

The **lookup resolver** (`-dns-lookup-resolver`, by default the system resolver) answers every lookup that someone with an address here can cause: the checks the app asks for, and the scheduled checks of claims on a domain that nobody holds or that another owner holds. Its answers show what the records look like and activate a domain nobody holds. They never suspend a domain, never count as a failure and never move a claim toward a takeover. A check the owner asks for may bring her suspended domain back at once, but only while nobody else claims the domain: while any other claim of it exists, her check does not bring it back, it only brings the office's own check forward, which decides. Otherwise the office's own check follows within about 20 minutes and decides, and suspends the domain again if her records are not there.

**Runtime proof.** The office believes the counting resolver only while it shows both properties: it answers the root zone's SOA record with the AD bit and a TTL of 0, answers a random name under the root (`dearpost-probe-<random>.`) with NXDOMAIN, the AD bit and an SOA record whose own TTL is 0, and answers SERVFAIL for `-dns-resolver-broken-name`; the office's own walk must also reach the root servers. It probes at start, again every hour while the probe passes and every minute while it fails; a probe that gets no answer, or whose walk fails, keeps the last result, but once the walk has failed in 3 probes in a row the office cannot show any answer fresh, so the result is bad until a walk succeeds again. Each failed walk of a probe logs an error, and so do the change to a bad result and, at info, the walk working again. Each answer that counts must also have a TTL of 0 on every record it used: each CNAME, the records found, or the SOA record of a negative answer (its own TTL, whatever its MINIMUM field says; a negative answer without one never counts), and it must be fresh (above).

**Checks put off.** A check whose answers cannot count changes nothing: the claim keeps its state, its failures and its run of checks toward a takeover, and shows the same problem. It neither passes a claimant nor fails an owner, so it can never suspend anyone. This happens when the counting resolver is not proven, when an answer has a TTL above 0 or is not shown fresh, and when the counting resolver does not answer at all: a lookup that fails is the zone's failure only if the resolver still answers a query for the root zone's SOA record and did not refuse the connection, so a restart of the resolver does not start a claimant's 72 hours again. When the office is the cause (no proof, an answer from a cache, the resolver down, the round out of time), the check is made again in about 15 minutes (a claim in a run, within its slot). When the zone is (its servers serve something else or do not answer the walk, or a lookup fails for now), the claim's checks back off: 15 minutes, then 30, doubling up to the usual wait (a day for a served domain, 6 hours for a suspended one, a slot for a claim waiting for one), and a claim in a run is checked again within its slot at most 3 times in a row; the first check that decides ends it. Every check round that puts checks off logs their number, and `Office.DomainCheckStats` counts them: `Unproven` without the proof, `Cached` for answers with a TTL above 0, `Unfresh` for answers that differ from what the zone's servers serve (a warning: a zone may simply have changed between the two lookups), `WalkFailed` for walks that the zone's servers did not answer over TCP in time, and `Unreachable` when the counting resolver does not answer. All but `Unfresh` log an error, as the operator must act on them: `WalkFailed` for many zones at once means that the office cannot reach name servers over TCP.

**Time and turns.** A check takes at most 30 seconds in all, both lookups, the walks and asking whether the resolver still answers included; an answer not shown fresh ends it at once. Lookups through the lookup resolver, which count for nothing, get 10 seconds. 16 checks run at a time, in rounds of at most 45 seconds a minute. The checks that may count go first, by kind: an owner's check that may bring a suspended domain back while another owner's claim is in a run toward a takeover, so a takeover never beats the owner's restore; the checks of such runs; the claims waiting for a suspended domain to start one; then the checks of the other served and suspended domains. 4 of the 16 workers are kept for them: the scheduled checks of other claims, which anyone with an address can cause, never keep them from their time. Within each kind the checks due are shared out between registration accounts (an address without one counts on its own): the accounts whose last check started longest ago go first, one claim each. The checks of an unverified claim whose zone's servers do not answer back off as above, however young the claim, and an account adds at most 10 claims a day, or `-max-hosted-domains` if that is more (`429 rate-limited` beyond), so removing claims and adding them again does not keep them checked every 15 minutes. `TestFairWithManyAccounts` loads the checks in several ways for 13 hours: accounts each holding 6 claims on zones that never answer the lookups and adding claims as often as allowed, with and without the claimant's own account among them; accounts each holding 9 suspended domains on zones whose name servers never answer the walk, whose checks may count and each hold a worker for the whole check; and that load again on an office with 4 workers, 1 kept, and 64 due claims loaded at a time, where 300 accounts weigh as several thousand do on the real limits. In each, a claimant waiting for a suspended domain gets each of her checks within about a minute of its time, and her run toward the takeover never starts again. Those lookups do take turns: with thousands of such accounts, the first check of a new claim on a domain nobody holds may come some minutes late.

**What a claimant learns.** The walk asks the zone's own name servers, so a claimant who runs them sees when the office checks the claim. A check of a run falls at a random time in the first 5 hours of its 6-hour slot, so each check seen places its slot's start within the 5 hours before it, and after a few the claimant knows the slots, though never the time of the next check within its 5 hours. To pass, the records must therefore be in place at least 5 of every 6 hours for 72 hours. This is accepted. A claimant who does not run the zone's name servers learns less: the app shows a failed check's problem at once, but a check that passes after it, the first of a run, changes nothing the app shows; the failure gives way to the waiting problem at a random time within the following 6 hours, unless a check fails meanwhile. While the counting resolver is not proven, the office's own checks bring no suspended domain back: an owner whose domain someone else claims stays suspended until the operator fixes the resolver (and the domain passes to no one meanwhile); without another claim, a check she asks for brings it back.

The counting resolver is BIND 9.18 or later (start `named -4` on a host without IPv6):

```
options {
    directory "/var/cache/bind";
    listen-on port 5300 { 127.0.0.1; };
    listen-on-v6 { none; };
    allow-query { localhost; };
    recursion yes;
    dnssec-validation auto;
    max-cache-ttl 0;
    max-ncache-ttl 0;
    stale-answer-enable no;
    stale-cache-enable no;
    prefetch 0;
    synth-from-dnssec no;
};
```

Then start the office with `-dns-resolver 127.0.0.1:5300`. With Docker, run the resolver in the office container's network namespace (`docker run --network container:<office> ...`), so that it is on the office's loopback. With these settings BIND 9.18.49 answered all of 84 queries for 28 names (3 rounds, 20 seconds each at most): every positive and negative answer with a TTL of 0 and, in signed zones, the AD bit, and `dnssec-failed.org` with SERVFAIL in 0.5 to 3 seconds. The same queries through BIND with a 5-minute cache gave the same answers, so working without a cache costs nothing in reliability.

Unbound is not supported as the counting resolver. With `cache-max-ttl: 0` and `cache-max-negative-ttl: 0` it keeps nothing, but it does not resolve reliably without its cache: in the same test Unbound 1.17.1 and 1.22.0 left 7 to 17 of the 84 queries unanswered, among them half of those for `dnssec-failed.org`, against 2 with a 5-minute cache. The office notices: its probe fails and no check counts. Unbound, or any other resolver, serves well as the lookup resolver.

`go test ./internal/resolver -run TestRealResolvers` runs BIND and Unbound in Docker, with and without a cache, against a test name server, and checks that without a cache no other lookup leaves anything a later one is answered from (chains of 1, 9 and 12 CNAMEs, and a chain answered too slowly for the office), and that every answer has a TTL of 0. It also runs two setups with a cache that a TTL alone did not show: BIND without a cache forwarding to BIND with one, which answers from that cache with a TTL of 0, and BIND keeping negative answers for at least 90 seconds (`min-ncache-ttl 90`) from a zone whose SOA MINIMUM is 0, which a negative TTL taken as the lower of the SOA record's TTL and its MINIMUM would show as 0. After the zone changes, the answers of these two are not shown fresh, while those of BIND and Unbound without a cache are, with the new records. With `DEARPOST_DOCKER_INTERNET=1` it also runs the probe, with a walk from the real root servers: it passes for BIND without a cache and fails for BIND and Unbound with a cache and for BIND with a negative cache. BIND forwarding to a cache may pass it, which is why answers must also be shown fresh. Lookups of real names through BIND without a cache are shown fresh.

## Docker

The image is built from the directory that holds both this repository and `protocol`:

```bash
docker build -f postoffice/Dockerfile -t dearpost/postoffice .
docker run -v dearpost:/var/lib/dearpost -p 8080:8080 dearpost/postoffice -domains example.org -api https://post.example.org
```

## Test

```bash
go test -race -timeout 40m ./...
```

The tests run several post offices on loopback and send letters between them. Under `-race` the office's tests take longer than `go test`'s default 10 minutes, hence the timeout.

`TestFairWithManyAccounts` runs 100 to 300 accounts per load (a quarter of that under `-race`). Set `DEARPOST_FAIR_ACCOUNTS` to run more, for example 3000 with `DEARPOST_FAIR_SHAPE=lookups` and `DEARPOST_FAIR_HOURS=20`; `DEARPOST_FAIR_SHAPE` runs one load alone (`lookups`, `lookups-busy`, `counting`, `counting-scaled`, `counting-scaled-busy`), `DEARPOST_FAIR_CHURN=0` keeps the lookup loads' claims in place, and `DEARPOST_FAIR_UNLIMITED=1` lifts the daily limit on adding claims.

## License

GNU Affero General Public License v3.0, see [LICENSE](LICENSE).
