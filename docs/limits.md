# Limits and abuse resistance

How the post office bounds memory and requests in flight, and the limits that hold back abuse. The limits of the envelope cache are on [Letters and the envelope cache](envelopes.md#shares-of-the-cache); the flags are in [Configuration](configuration.md#network-limits).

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
