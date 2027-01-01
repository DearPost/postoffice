# Limits and abuse resistance

How the post office bounds memory and requests in flight, and the limits that hold back abuse. The limits of the envelope cache are on [Letters and the envelope cache](envelopes.md#shares-of-the-cache); the flags are in [Configuration](configuration.md#network-limits).

- [What a person has, and when more comes back](#what-a-person-has-and-when-more-comes-back)
  - [Why it does not pay to abuse](#why-it-does-not-pay-to-abuse)
- [What an address holds](#what-an-address-holds)
  - [The owner always gets through](#the-owner-always-gets-through)
- [Push tokens](#push-tokens)
- [Memory](#memory)
- [Requests in flight](#requests-in-flight)
- [Old email](#old-email)
- [Letters, uploads and acknowledgements](#letters-uploads-and-acknowledgements)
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
| Registrations of one device, only where `-device-limit` is set | up to 3, as set | when the month of the last one is over, at most 31 days (`-device-window`) | | |

The numbers are the defaults, but for the last row: `-device-limit` is off unless the operator sets it, since it needs a key of DeviceCheck or of Play Integrity ([Registration](registration.md)). Without it nothing counts the devices, and only the places of the account hold.

- **Places.** An address in use holds a place, and so does one that waits for its deletion. A deleted one holds it until the time in the table, counted from the request, so the first step ends with the deletion itself (`-deletion-days`, if that is longer). The answer to the deletion says when (`place_at`). An address left for another post office gives its place back by the same steps, counted from the day the person left. If reports about the person still count, the place comes back 30 days after the request at the earliest.
- **Own domains.** An address on a domain hosted here for a person of the same account holds one of the 10 places for those, and does not count for the device. An address keeps the kind of place it was registered with through every change.
- **Changes.** Taking an address back, moving to another post office, and changing an address that was closed with its domain count for nothing. Such a closed address must have been given by somebody else: one on a domain the person passed on counts like any other. And it holds once for each address: if its domain comes back and passes on again, the next change counts.
- **Coming back** from another post office to an address left here takes a place like a new address. If the place given up is still held, it takes that one.
- **Devices.** Apple and Google tell only the month of the last registration, so it counts as made on the first. With 30 days the count ends with that month, for February on 2 or 3 March. The longest wait is 31 days, after a registration on the first of a month of 31 days.
- **Cases nobody foresaw.** `postoffice grant-name -beyond-limits` lets one registration pass the limits of the account and the device, also that of a person who comes back to an address left here ([Granting an address](registration.md#granting-an-address)).

### Why it does not pay to abuse

- **Taking names.** A deleted name is given out to nobody again, so each one costs a place. An account that deletes and registers without a pause gets 3 names at once, 3 more in the second week and 3 more a month later, then no more for a year: 9 more with every change used. With `-device-limit 3` each also needs a device that has registrations left, 3 a month.
- **Shedding reports.** A change of address sheds none. Deleting a reported address gives the place back after 30 days, by when a report of an unwanted letter has faded, and its sender starts with the budget of a new address.
- **Many accounts on one phone.** With `-device-limit 3` the phone is counted, whatever account signs in: 3 a month in place of 3 a year. Without the flag nothing counts the phone. It is a bound on a farm of accounts, not the main one: each account also has to be an Apple or Google account of its own, and a new address starts with the smallest budget of first letters.
- **Addresses on an own domain.** Names there are the owner's own and nobody else could take them. The owner's account holds 10 at a time, and those of other accounts use a place of theirs and count for their device. So of 1000 grants to oneself 10 register at a time, whatever room the domain has (`-max-hosted-addresses`).
- **Passing a domain on and back.** An owner who hands a domain over keeps the addresses they have there, and what holds a place goes on holding it. However often a domain passes to and fro, an address on it changes for free once.

## What an address holds

Everybody who writes to an address fetches its record, and the office keeps every version of it for 30 days. So a record, its versions and the list of blocks have a maximum. Each is far above what people reach, and each refusal names a time or a way that is open now.

| | At most | What people reach | After a refusal |
|---|---|---|---|
| Devices of a record that are not revoked | 32 | 10 | Revoke one. |
| Its certificates, those of revoked devices included | 64 | one more for each device replaced, where the app leaves the old certificate in the record | An app that uploads a record without the certificates of revoked devices makes room, as a change of address does. |
| Its device ids, revoked ones included | 1000 | 20 after ten years with a new phone and computer every year | A rebind starts anew. Somebody gets there only by adding devices for weeks with a stolen identity key, and then the owner needs a new one anyway. |
| Devices that wait for their 24 hours | 4 | 3, set up with the recovery code in one evening | Confirm or revoke one, or wait until the first becomes active, at most 24 hours. |
| Versions that wait for the [log](key-transparency.md#how-the-log-works) | 6: 4 for devices that add themselves, 5 for any change, the last only for one that secures the address | 5: a registration, two devices, two confirmations | The next epoch, at most an hour; up to three hours for a device that adds itself after six changes in a row. |
| Replaced versions of all records of a person, kept 30 days | 24 MiB, with room to confirm and revoke every device | 4.5 MB: 100 changes with five devices | When enough versions are 30 days old. Confirming and revoking devices goes on. |
| Senders a person blocks | 10,000 | ten a day for almost three years | Unblock one. A sender blocked already is never refused, whichever device sends the block again, and the devices drop letters of a sender they block themselves. |
| Key histories to one device | 2 at once; 120 an hour, 30 of them at once, and one more for every 4 MiB | one a day, and one after each change | At most a few minutes; the daily check of an app comes again by itself. |
| Records from devices that no address knows, per network | 60 an hour, 30 of them at once; one that is stored does not count | one | A minute. A device of an address is never counted here. |

The log takes one version of an address an hour, so with three devices (28 KB a record) nobody uses up the room for versions: 720 of them take 20 MB.

The largest amount one person can store is on [Data](data.md#the-most-one-person-stores).

### The owner always gets through

The identity key may be in the hands of somebody else: with a stolen device, or a recovery code that was found. They can add a device, which waits for 24 hours, and the owner has that time to revoke it. So no limit stands in the way of securing the address, that is of a revocation or a confirmation by an active device, a rebind or its cancel:

- every other change leaves a place in the log. Securing the address passes at once, or in the next epoch if the owner used that place already;
- the room for versions keeps enough for confirming and revoking every device of the record;
- a revocation takes no record over its maximum, and an office that finds a stored record above it, from before there was one, lets its owner go on revoking and confirming;
- the limit per network counts only devices that no address knows.

Cancelling a deletion changes no record, so no such limit concerns it.

## Push tokens

A device registers its push token with the push gateway through the office, sealed, so the office cannot see whether the token is real. The gateway tells it later: `gone` means that Apple or Google call the token invalid. Many of those count against the gateway, which then slows pushes to the new devices of the whole office ([Push gateway limits](push-gateway-limits.md#pushes-to-tokens-never-accepted)).

So a device with 3 `gone` answers in a day, or a person with 4 on all devices together, waits before the next registration: 429 with `Retry-After`, 8 hours or less for one more and at most a day and a half. An honest device has one such answer in months, when its app is removed. Meanwhile the app fetches letters without pushes, as it does without a gateway, and nothing is lost. A handle that ran out does not count, nor does a failure of the gateway or the push service. The counts are in memory only, for those who had such an answer. Refusals are counted as `push-tokens` in `dearpost_limit_refused_total`.

## Memory

No memory is held for bytes a client has not sent. A request signed with the body hash is checked before its body is read, and an envelope streams into the cache with one buffer of about 144 KiB. Small bodies that cannot be checked first wait in a pool of their own, limited per client network ([below](#bodies-that-cannot-be-checked-first)).

An envelope on its way in counts 160 KiB, whatever its size: more than the buffer alone, since the office also checks it. So 100 MiB of the senders' budget (below) take 640 uploads at once. Other bodies are held in memory as a whole and take room as they arrive: 4 KiB first, then twice as much each time that is full, up to the declared length.

Senders, devices picking up letters and the workers that send returns to other post offices have budgets of their own that never lend to each other, so a sender can never tell from its answers that a device is fetching or a return is going out:

- the return workers get 1 MiB;
- of what is left after them and the pool for unchecked bodies, pickups get a quarter;
- senders get the rest.

A key history goes out record by record from the budget for pickups, so it takes the memory of its largest record, at most 1.4 MB, whatever its length. Without memory the office answers 503 `unavailable` with `Retry-After`. The daily check of an app carries no record and needs none.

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

An open stream is not such a request. A device holds two at once, a newer one replacing the one that has been quiet longest, and opens at most 300 an hour, 60 at once; more are answered 429 and counted in `dearpost_limit_refused_total{limit="stream-opens"}`. An app opens one when it comes to the screen and when the last one broke, which stays far below that even on a line that breaks all the time.

## Old email

[Old email](old-email.md) comes from servers that keep a message and try again after a temporary error, so every limit but the size answers with one, while the sender's server is connected. A message is late by minutes or hours then, not lost.

| What is limited | How much | Answer | `limit` |
|---|---|---|---|
| Messages to one person | 60 an hour | `451 4.7.1` | `oldmail-hour` |
| Messages to the role addresses (`abuse@`, `postmaster@`) | 60 an hour, apart from the person who gets them | `451 4.7.1` | `oldmail-role-hour` |
| Messages from one network to one of these | a third: 20 an hour | `451 4.7.1` | `oldmail-network-hour` |
| Bytes to one person | half of what is free of old email's share, and always two of the largest messages | `452 4.2.2` | `oldmail-address-share` |
| Bytes from one network | the same | `451 4.7.1` | `oldmail-network-share` |
| Bytes from one network to one person | a third of what the person may hold, and always one message | `451 4.7.1` | `oldmail-network-address-share` |
| Bytes of all old email | its share, a quarter of the cache | `452 4.3.1` | `oldmail-share` |
| Recipients that do not exist | 10 a day for one sender in a network; 200 a day for a network, and one more for every 5 addresses that exist it wrote to that day | `450 4.7.1` | `oldmail-harvest` |

The office counts each refusal in `dearpost_limit_refused_total{limit="..."}`. A few are normal. Many over days, without a flood that explains them, mean that a limit has become too small for the people here.

- **Bytes count until the message would expire,** 3 days, fetched or not. So "mailbox full" never tells a sender when somebody's devices were there. An address whose devices have all been away for more than a week gives the same answer.
- **Half of what is free** means that a sender or a recipient on its own gets up to a third of the share, and that a few busy ones cannot use it up: five leave more than a quarter of it free. With a fixed number the office would refuse mail while most of the share is empty.
- **A network** is one IPv4 address or an IPv6 /64, and for bytes an IPv6 /48.
- All these counts but the share of all old email are in memory, under keyed hashes, and start again with the office.

What a person may receive, or a network send, until it expires:

| Cache | Share of old email | One alone | With the share half used | At least |
|---|---|---|---|---|
| 8 GiB | 2 GiB | 680 MiB | 512 MiB | 50 MiB |
| 15 GiB | 3.75 GiB | 1.25 GiB | 960 MiB | 50 MiB |

One network to one person: 290 MiB alone, 170 MiB with the share half used and at least 25 MiB with a cache of 8 GiB; 550, 320 and 25 MiB with 15 GiB.

## Letters, uploads and acknowledgements

Limits that nobody reaches by writing and reading letters. Each refusal is counted in `dearpost_limit_refused_total`, by the name in the last column: a count that rises on an office without abuse means that a limit is too low.

| | At most | What people reach | Above it | Counted as |
|---|---|---|---|---|
| Sealed keys of a letter, one per device of the recipient | 64 | 10 | `400`: no app seals one like that | |
| Unfinished uploads of a person | 16, for 24 hours each | 4, as many as may arrive at once | `429`; there is room when one is finished, dropped or 24 hours old | `uploads` |
| The request that begins an upload | 4 KB | 0.4 KB | `413` | |
| Acknowledgement requests of a device at once | 2 | 1: the apps send one after the other | `429` for 10 seconds; the letters come again and are acknowledged then | `acks` |
| Acknowledgements written for one request in its turn | 16 of the 256 in a transaction | a page of the inbox has 100, so 7 turns | Nothing is refused, the rest is written in the next turns | |
| Returns from one other post office to one person | 1000 at once, and 1000 more over 30 days | a few | Taken and dropped, so that the returns for others go on. Letters dropped like this are deleted from the sender's device after 16 days without a word. | `returns` |

**Uploads take room as they arrive.** An upload holds 4 KB of the cache when it begins, and then what arrived of it. So the 16 of a person hold 64 KB if nothing arrives, and never more than the person's [share](envelopes.md#shares-of-the-cache). A part that finds the cache full waits like a letter, and what arrived before stays. If the cache fills with halves of letters, none of them can end before others are 24 hours old: with 5 GB that takes 160 people who break off a letter of 32 MB each on one day.

**Returns.** 1000 returned letters are 33 a day for a month, all to people at one post office of whom none opened the app for a week. The other way to get there is an office that loses its cache, which returns every waiting letter: that takes 143 letters a day to its people in that week.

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

**The post office directory.** `GET /v0/directory` needs no signature, so its requests count for the network they come from: 6,000 an hour, 1,000 at once. An app asks once a day. If a fifth of the apps ask in the busiest hour, that is enough for 30,000 devices behind one address of a mobile operator. Past it the answer is `429`, and the app goes on with the copy it has and asks again later. The answer lies ready in memory, and an app that has it already is told so in a few bytes.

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
- a share of each device's one-time prekeys for people its owner did not write to, so that nobody can empty its stock ([What a sender can still learn](envelopes.md#what-a-sender-can-still-learn));
- limits on lookups of missing addresses;
- blocks, rate limits that people never reach, reserved names and look-alikes of them ([Reserved names](reserved-names.md)), and names never reused.

Its own people are held to the limits of other post offices before they are asked, per post office rather than per domain: the domains discovery finds at one host and port, or under one domain key, share one budget. So a burst of letters to people who exist across several domains of one post office is never refused there.

A known gap: reports count against the address they are about, not against the other addresses of the same registration account.

## When a limit is reached

`dearpost_limit_refused_total{limit="…"}` in `/metrics` counts the refusals by the limit that was hit, never for whom. Those of [old email](#old-email) and of [letters, uploads and acknowledgements](#letters-uploads-and-acknowledgements) are in their own tables; the others:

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
| `stream-opens` | Streams one device opened |
| `directory` | The requests of one network for the [post office directory](#requests-an-hour) |
| `descriptor-lookups`, `new-domains` | Post offices seen for the first time: at once, and in a day under one registrable domain |
| `push-tokens` | [Push tokens](#push-tokens) that turned out to be invalid |
| `record-size` | A record above its maxima, also one another post office served |
| `devices-waiting` | A fifth device that waits |
| `log-places` | A version while too many of the address wait for the log |
| `record-versions` | A change without room for its versions |
| `self-add-network` | A record from a device no address knows, from a network that sent too many |
| `history-device`, `history-network` | A key history: too many for the device; too many requests from the network that did not verify |
| `history-memory` | A key history while the memory for answers to devices was in use |
| `blocks` | A new sender on a full list |

All of them should stay at or near zero. One that keeps growing is too small for the office, or somebody tries to use it up. Every refusal but `acks-per-request`, `record-size` and `blocks` names a time after which the same request passes.

**What the counters take.** Each limit counts for at most 200,000 devices, addresses or networks at once, 100,000 for networks that are not signed in, about 25 MB. When all are taken, a tenth goes: those that have most of their limit back. They start again with everything, so nobody is refused for it, and whoever is at the limit stays there however many new ones come. That takes 10 to 40 milliseconds, once for every 20,000 new ones.

`decode` counts what was too deep or too large to decode ([PROTOCOL.md, section 3.2](https://github.com/DearPost/protocol/blob/main/PROTOCOL.md#32-encoding)). `broken-answers` is no limit: another post office answered with something that breaks the rules of the protocol, so the app got `office-down` in its place and asks again later.
