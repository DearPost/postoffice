# Limits and abuse resistance

How the post office bounds memory and requests in flight, and the limits that hold back abuse. The limits of the envelope cache are on [Letters and the envelope cache](envelopes.md#shares-of-the-cache); the flags are in [Configuration](configuration.md#network-limits).

- [What a person has, and when more comes back](#what-a-person-has-and-when-more-comes-back)
  - [Why it does not pay to abuse](#why-it-does-not-pay-to-abuse)
- [Push tokens](#push-tokens)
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

## Push tokens

A device registers its push token with the push gateway through the office, sealed, so the office cannot see whether the token is real. The gateway tells it later: `gone` means that Apple or Google call the token invalid. Many of those count against the gateway, which then slows pushes to the new devices of the whole office ([Push gateway limits](push-gateway-limits.md#pushes-to-tokens-never-accepted)).

So a device with 3 `gone` answers in a day, or a person with 4 on all devices together, waits before the next registration: 429 with `Retry-After`, 8 hours or less for one more and at most a day and a half. An honest device has one such answer in months, when its app is removed. Meanwhile the app fetches letters without pushes, as it does without a gateway, and nothing is lost. A handle that ran out does not count, nor does a failure of the gateway or the push service. The counts are in memory only, for those who had such an answer. Refusals are counted as `push-tokens` in `dearpost_limit_refused_total`.

## Memory

No memory is held for bytes a client has not sent. A request signed with the body hash is checked before its body is read, and an envelope streams into the cache with one buffer of about 144 KiB. Small bodies that cannot be checked first wait in a pool of their own, limited per client network.

Senders, devices picking up letters and the workers that send returns to other post offices have budgets of their own that never lend to each other, so a sender can never tell from its answers that a device is fetching or a return is going out:

- the return workers get 1 MiB;
- of what is left after them and the pool for unchecked bodies, pickups get a quarter;
- senders get the rest.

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
