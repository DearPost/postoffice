# Limits and abuse resistance

How the post office bounds memory and requests in flight, and the limits that hold back abuse. The limits of the envelope cache are on [Letters and the envelope cache](envelopes.md#shares-of-the-cache); the flags are in [Configuration](configuration.md#network-limits).

- [What a person has, and when more comes back](#what-a-person-has-and-when-more-comes-back)
  - [Why it does not pay to abuse](#why-it-does-not-pay-to-abuse)
- [Memory](#memory)
- [Requests in flight](#requests-in-flight)
- [Requests an hour](#requests-an-hour)
- [Other post offices](#other-post-offices)
- [Abuse resistance](#abuse-resistance)
- [When a limit is reached](#when-a-limit-is-reached)

## What a person has, and when more comes back

No limit is a dead end. A refusal says when the same request passes (`until`), or there is something the person can do now that passes it. What was used comes back by steps, counted over the last 365 days: the first two cover what happens to people, and only somebody who takes name after name waits a year.

| | At once | More after | Then after | Then after |
|---|---|---|---|---|
| Addresses of one Apple or Google account | 3 in use (`-max-addresses-per-account`) | the first 3 deleted: 7 days | the next 3: 30 days | 365 days |
| Its addresses on domains it hosts here | 10 in use | the first 10: 7 days | the next 10: 30 days | 365 days |
| Changes to a new name | 3 (`-address-changes`) | 3 more, 7 days after the last | 3 more, 30 days after the last | 365 days |
| Changes to a new name on domains the person hosts here | 10 (`-own-domain-changes`) | 10 more, 7 days | 10 more, 30 days | 365 days |
| Registrations of one device (`-device-limit`) | up to 3 | when the month of the last one is over, at most 31 days (`-device-window`) | | |

- **Places.** An address in use holds a place, and so does one that waits for its deletion. A deleted one holds it until the time in the table, counted from the request, so the first step ends with the deletion itself (`-deletion-days`, if that is longer). The answer to the deletion says when (`place_at`). An address left for another post office gives its place back by the same steps, counted from the day the person left. If reports about the person still count, the place comes back 30 days after the request at the earliest.
- **Own domains.** An address on a domain hosted here for a person of the same account holds one of the 10 places for those, and does not count for the device. An address keeps the kind of place it was registered with through every change.
- **Changes.** Taking an address back, moving to another post office, and changing an address that was closed with its domain count for nothing. Such a closed address must have been given by somebody else: one on a domain the person passed on counts like any other. And it holds once for each address: if its domain comes back and passes on again, the next change counts.
- **Coming back** from another post office to an address left here takes a place like a new address. If the place given up is still held, it takes that one.
- **Devices.** Apple and Google tell only the month of the last registration, so it counts as made on the first. With 30 days the count ends with that month, for February on 2 or 3 March. The longest wait is 31 days, after a registration on the first of a month of 31 days.
- **Cases nobody foresaw.** `postoffice grant-name -beyond-limits` lets one registration pass the limits of the account and the device, also that of a person who comes back to an address left here ([Granting an address](registration.md#granting-an-address)).

### Why it does not pay to abuse

- **Taking names.** A deleted name is given out to nobody again, so each one costs a place. An account that deletes and registers without a pause gets 3 names at once, 3 more in the second week and 3 more a month later, then no more for a year: 9 more with every change used. Each needs a device that has registrations left, 3 a month.
- **Shedding reports.** A change of address sheds none. Deleting a reported address gives the place back after 30 days, by when a report of an unwanted letter has faded, and its sender starts with the budget of a new address.
- **Many accounts on one phone.** The device limit counts the phone, whatever account signs in: 3 a month in place of 3 a year. It is a bound on a farm of accounts, not the main one: each account also has to be an Apple or Google account of its own, and a new address starts with the smallest budget of first letters.
- **Addresses on an own domain.** Names there are the owner's own and nobody else could take them. The owner's account holds 10 at a time, and those of other accounts use a place of theirs and count for their device. So of 1000 grants to oneself 10 register at a time, whatever room the domain has (`-max-hosted-addresses`).
- **Passing a domain on and back.** An owner who hands a domain over keeps the addresses they have there, and what holds a place goes on holding it. However often a domain passes to and fro, an address on it changes for free once.

## Memory

No memory is held for bytes a client has not sent. A request signed with the body hash is checked before its body is read, and an envelope streams into the cache with one buffer of about 144 KiB. Small bodies that cannot be checked first wait in a pool of their own, limited per client network ([below](#bodies-that-cannot-be-checked-first)).

Senders, devices picking up letters and the workers that send returns to other post offices have budgets of their own that never lend to each other, so a sender can never tell from its answers that a device is fetching or a return is going out:

- the return workers get 1 MiB;
- of what is left after them and the pool for unchecked bodies, pickups get a quarter;
- senders get the rest.

Uploads in flight are limited per sender and per other post office. Only those whose headers cannot be checked first are also limited per client network, by count and by size, so a sender behind a carrier's NAT is not crowded out by others on its address.

Answers of other post offices are read within caps. A body that stalls or comes below the floor is cut off and answered 408 `slow-upload`, which clients take as a sign to send the same bytes again; a client that goes away mid-body gets no answer. The office's own answers go out under the same floor for devices: a client may take 30 seconds without a byte, and 1 KiB/s on average after the first 30 seconds. An answer of 1 MiB may so take 17 minutes, and one that a client stopped taking ends after 30 seconds.

What is passed on from another post office, a record or a refusal, stays counted in the senders' budget until the client has taken it, with the client's bodies: at most a sixteenth of the budget per person, at least 2 MiB. That is about 35 records of 60 KB at once. Above it the answer is 503 with `Retry-After`.

### Bodies that cannot be checked first

A registration, a rebind and the record of a device that adds itself carry the keys they are checked with, so their body is read first. Their pool is a sixteenth of the memory, at least 16 MiB, and takes bytes only as they arrive.

| | Up to 256 KiB | Over 256 KiB, up to 1 MiB |
|---|---|---|
| Who sends them | Every registration (about 70 KB, and an attestation of at most 64 KiB), every rebind, a record of up to 25 devices | A record with more devices than that |
| Of the pool | All that the others leave: at least three quarters | At most a quarter |
| One IPv4 address or IPv6 /64 | 512 KiB | 1 MiB |
| One /24 or /48 | 1 MiB | 2 MiB |

- While more than half of the pool is taken, a body has to come at 4 KiB/s on average after the first 30 seconds, not 1 KiB/s. A registration of 170 KB passes at about 2.4 KiB/s then, and at 0.9 KiB/s otherwise.
- **The ceiling:** 12 networks (/24 or /48) that each hold 1 MiB, and send it again every minute and a half, about 1 Mbit/s in all. Then registrations, rebinds and new devices are told to come back in 10 seconds. Letters, pickups and revoking a device do not use this pool.

## Requests in flight

A request signed with the body hash is counted against its device (32) and its address (64), or against the other post office that signed it. Only requests that cannot be checked first are counted against their network, so people behind one shared address are not crowded out by one of them.

## Requests an hour

Every request a device signs counts against one rate, whatever it asks for: 12,000 an hour, 3,000 at once. So does every request signed by an identity key, per address. Several addresses in one app are several devices, each with its own rate.

The busiest honest hour that was worked out is an app that comes back after three weeks: 500 letters to fetch over a line that breaks (1,010 requests), 100 of its own letters of the largest size going out in parts of 1 MiB (3,500), lookups, keys, settings and streams opened anew (300). If an old build asks twice for everything, that is 9,600. The rate allows 15,000 in the first hour.

- A request counts once its signature proved the device, so nobody else can use the rate up. A device past its rate is refused before the signature is checked.
- The answer is `429 rate-limited` with `Retry-After`, a few seconds at most: one request comes back every 0.3 seconds. The apps take it as "later", as for any other limit.
- One device at its rate costs about 4 seconds of one processor core an hour. The office checks about 3,000 signatures a second per core, so 900 devices at their rate would fill one core.
- One request acknowledges at most 1,000 items, four writes. An app acknowledges what a page of the inbox brought, 100 items at most. A larger one is answered 400.
- Checking who opens a stream counts against the network like the check of any other request, for the moment it takes; the open stream does not.

**Nonces.** The office remembers the nonce of every signed request for 10 to 20 minutes, 16 bytes of a keyed hash each, so that no request passes twice. It never forgets one early.

- A device at its rate leaves at most 3,000 + 12,000 × 20/60 = 7,000 of them, another post office at its rate 8,700.
- All together are 1,048,576 at most, about 40 to 50 MB. That is 870 signed requests a second for 20 minutes.
- While three quarters are taken, whoever has 500 of them already waits, and the others go on. When all are taken everybody waits, at most 20 minutes; the answer says how long. An office with more than about 600 signed requests a second for 20 minutes and more needs a larger `maxNonces`: at 100 requests a person a day that is half a million people.

## Other post offices

The limits of another post office count for its registrable domain: the public suffix and one label more. Subdomains of one domain share them, and share its age and standing: `mail.example.com` and `example.com` are one. So do the departments of a university that run post offices of their own; if they are more than one budget holds, they need domains of their own.

Names under a suffix that a service gives out to anyone, such as `duckdns.org`, cost nothing. They count as that suffix, in the same numbers as one registrable domain, and each name has a part of them:

- A name alone gets a quarter, and less while others under the suffix take much: what is left is shared so that a new name always finds room. With 10 names that take all they can, a quiet one still finds a sixth of its quarter, with 60 a twentieth.
- Each name has its own age and its own standing, so a report about one does not lower the others.

| Per registrable domain, or per suffix | Limit | One name under a suffix |
|---|---|---|
| Requests | 20,000 an hour, 2,000 at once | a quarter |
| Requests in flight | 1,024 | a quarter |
| Uploads in flight | 64 | a quarter |
| The cache | a quarter of it (`-domain-share`), over 7 days | a quarter of that |
| First letters a day | 50, growing by 50 a day to 1,550, more with replies | its own limit by age, at most a quarter of 1,550 for the suffix |
| Addresses that do not exist | 200 a day, and one for every 5 that do | 200, within 800 for the suffix |

**Who meets them first.** A small office at home under a dynamic-DNS name whose suffix others misuse: its letters wait and go out later, none is lost. A domain of its own takes it out of that. An office of 10,000 people that sends 50,000 letters a week of 300 KB needs 15 GB a week here, more than the quarter of a 5 GB cache: watch `dearpost_cache_refused_total{limit="domain"}` ([Sizing the cache](envelopes.md#sizing-the-cache)).

## Abuse resistance

The office resists abuse as PROTOCOL.md section 13 describes:

- a daily budget of first letters per sender, which replies raise and reports lower;
- budgets per remote sender and domain;
- reports proven by report tags and passed to the sender's office;
- growing delays for prekey claims without a letter;
- limits on lookups of missing addresses;
- blocks, rate limits that people never reach, reserved names and look-alikes of them ([Reserved names](reserved-names.md)), and names never reused.

Its own people are held to the limits of other post offices before they are asked, per post office rather than per domain: the domains discovery finds at one host and port, or under one domain key, share one budget. So a burst of letters to people who exist across several domains of one post office is never refused there.

A known gap: reports count against the address they are about, not against the other addresses of the same registration account.

## When a limit is reached

`dearpost_limit_refused_total` counts the refusals by the limit that was hit, never for whom:

| `limit` | What ran out |
|---|---|
| `signer-rate` | The requests of one device or identity key |
| `office-rate` | The requests of another post office |
| `nonces` | The memory for nonces |
| `acks-per-request` | More than 1,000 acknowledgements in one request |
| `open-bodies` | A network's part of the pool for bodies that cannot be checked first |
| `stream-check` | A network's checks of who opens a stream, at once |
| `passed-on` | One person's part of the memory for what other post offices answer |
| `domain-letters`, `sender-letters` | First letters of another post office, or of one of its people |
| `domain-misses`, `writer-misses` | Addresses that do not exist, asked for by another post office, or by one of its people |
| `lookups` | Different addresses one person here looked up in a day |

All of them should stay at or near zero. One that keeps growing is too small for the office, or somebody tries to use it up. Every refusal but `acks-per-request` names a time after which the same request passes.

**What the counters take.** Each limit counts for at most 200,000 devices, addresses or networks at once, 100,000 for networks that are not signed in, about 25 MB. When all are taken, a tenth goes: those that have most of their limit back. They start again with everything, so nobody is refused for it, and whoever is at the limit stays there however many new ones come. That takes 10 to 40 milliseconds, once for every 20,000 new ones.

`broken-answers` in the same metric is no limit: another post office answered with something that breaks the rules of the protocol, so the app got `office-down` in its place and asks again later.
