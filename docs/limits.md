# Limits and abuse resistance

How the post office bounds memory and requests in flight, and the limits that hold back abuse. The limits of the envelope cache are on [Letters and the envelope cache](envelopes.md#shares-of-the-cache); the flags are in [Configuration](configuration.md#network-limits).

- [What a person has, and when more comes back](#what-a-person-has-and-when-more-comes-back)
  - [Why it does not pay to abuse](#why-it-does-not-pay-to-abuse)
- [What an address holds](#what-an-address-holds)
  - [The owner always gets through](#the-owner-always-gets-through)
  - [When a limit is reached](#when-a-limit-is-reached)
- [Memory](#memory)
- [Requests in flight](#requests-in-flight)
- [Abuse resistance](#abuse-resistance)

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

### When a limit is reached

`dearpost_limit_refused_total{limit="…"}` in `/metrics` counts the refusals of each limit, never for whom. People should not meet these limits, so a number that grows means that a limit has become too small, or that somebody tries to use the office up:

| `limit` | What was refused |
|---|---|
| `record-size` | A record above its maxima, also one another post office served |
| `devices-waiting` | A fifth device that waits |
| `log-places` | A version while too many of the address wait for the log |
| `record-versions` | A change without room for its versions |
| `self-add-network` | A record from a device no address knows, from a network that sent too many |
| `history-device`, `history-network` | A key history: too many for the device; too many requests from the network that did not verify |
| `history-memory` | A key history while the memory for answers to devices was in use |
| `blocks` | A new sender on a full list |

## Memory

No memory is held for bytes a client has not sent. A request signed with the body hash is checked before its body is read, and an envelope streams into the cache with one buffer of about 144 KiB. Small bodies that cannot be checked first wait in a pool of their own, limited per client network.

Senders, devices picking up letters and the workers that send returns to other post offices have budgets of their own that never lend to each other, so a sender can never tell from its answers that a device is fetching or a return is going out:

- the return workers get 1 MiB;
- of what is left after them and the pool for unchecked bodies, pickups get a quarter;
- senders get the rest.

A key history goes out record by record from the budget for pickups, so it takes the memory of its largest record, at most 1.4 MB, whatever its length. Without memory the office answers 503 `unavailable` with `Retry-After`. The daily check of an app carries no record and needs none.

Uploads in flight are limited per sender and per other post office. Only those whose headers cannot be checked first are also limited per client network, by count and by size, so a sender behind a carrier's NAT is not crowded out by others on its address.

Answers of other post offices are read within caps. A body that stalls or comes below the floor is cut off and answered 408 `slow-upload`, which clients take as a sign to send the same bytes again; a client that goes away mid-body gets no answer.

## Requests in flight

A request signed with the body hash is counted against its device (32) and its address (64), or against the other post office that signed it. Only requests that cannot be checked first are counted against their network, so people behind one shared address are not crowded out by one of them.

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
