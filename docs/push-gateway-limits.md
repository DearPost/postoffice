# Push gateway limits

The push gateway serves any post office, so every resource it shares is bounded per post office and per network. This page covers the limits per post office, how the gateway learns and keeps post office keys, the full abuse model, and what the bounds leave open. Running the gateway is on [Push signals and the push gateway](push-gateway.md).

- [Limits per post office](#limits-per-post-office)
  - [Registrable domains and private suffixes](#registrable-domains-and-private-suffixes)
  - [Established domains](#established-domains)
  - [Registrations](#registrations)
  - [Signals](#signals)
  - [Requests at once](#requests-at-once)
  - [Nonces](#nonces)
  - [Sends](#sends)
  - [Fair turns for slots](#fair-turns-for-slots)
  - [Pushes to tokens never accepted](#pushes-to-tokens-never-accepted)
- [Post office keys](#post-office-keys)
  - [Checking requests](#checking-requests)
  - [Tickets](#tickets)
  - [Requests without a ticket](#requests-without-a-ticket)
  - [Lookups](#lookups)
  - [Key changes](#key-changes)
- [Abuse model](#abuse-model)
- [What the bounds leave](#what-the-bounds-leave)

## Limits per post office

### Registrable domains and private suffixes

Limits apply per registrable domain (the public suffix and one more label), so that the subdomains anyone can make with wildcard DNS count as one post office: `a.example.org` and `b.example.org` share the budget of `example.org`.

Names under a suffix of the private section of the Public Suffix List, which services give out to anyone for free (`github.io`, `duckdns.org`, `netlify.app`, `pages.dev`, ...), share the budget of that suffix. `home1.duckdns.org` and `home2.duckdns.org` together get no more than the limits of one registrable domain, `duckdns.org`: its budgets, and as many requests, checks and sends held and waiting together as one domain may hold and have waiting.

Each name there gets a quarter of them (also of the nonces and known post offices), and one lookup at once, four for the suffix, so that one name cannot take what the others need. A name is established, warned about and has its kept connections on its own once established: what another name there proved does not count for it, and new names there share one part of the kept connections. A home post office does better with a domain of its own, which no one else shares.

### Established domains

A registrable domain is established once it has had known post offices for a week and Apple or Google accepted its pushes to at least three devices on at least three days. Only these counts are kept, per domain, in `offices.db`, with the last day counted; which devices were counted is held in memory under keyed hashes.

A device counts for one registrable domain only, the first whose push reached it, while that domain is known, so that the devices of a few users cannot make many domains established; after a restart a device may count once more, also for another domain.

A domain that is not established is served fully while there is room, and yields to established ones when there is not ([Fair turns for slots](#fair-turns-for-slots)).

### Registrations

A device registers when its push token changes, when the app is reinstalled, and at least once a week, so a post office with N devices registers about N / 168 tokens an hour on average. Peaks come after an app release, when many devices register within a day.

The default of 200,000 an hour (burst 20,000) covers about 6.7 million devices on one registrable domain at five times the average rate: 200,000 × 168 / 5. For more, raise `-office-registrations-per-hour` to about N × peak / 168. A registration refused for the limit is not lost: the device is told to try again later.

### Signals

Each device is woken at most three times an hour per post office, and usually far less: once for a batch of letters, and when its prekeys run low. The default of 1,000,000 handles an hour (burst 50,000) covers about 5 million devices that are each woken five times a day on average.

### Requests at once

A registrable domain may run 8 signal requests at once (`-office-requests`) and, apart from them, 4 registrations (`-office-register-requests`); up to 8 more of each may wait up to 2 seconds for a slot. The reference post office sends at most 6 signal requests at once.

A request that gets no slot is answered busy and spends no rate, and the check of its signature is given back to its registrable domain's budget (up to as many again as that budget, so checks stay bounded). Its nonce is recorded once its signature verified, so that a copy of it is refused without another check; the post office signs the request anew when it tries again. A request rate-limited after its signature verified spends that check, but none of the rate that refused it.

### Nonces

A registrable domain may hold as many request nonces as its rate limits allow in the 20 minutes nonces are kept, at most a quarter of the replay cache: 262,144 with the defaults. Set `-office-nonce-quota` to change it.

### Sends

A registrable domain may hold a quarter of the send slots of each push service (64 of the default 256), so a few busy post offices cannot hold up the others. It may have waiting as many sends as its signal requests under way carry (up to 16 each), and at least a quarter of the slots, so its own sends are never turned away for waiting, whatever `-send-concurrency` is; a send past that is answered `later` at once.

The names under a private suffix together hold and have waiting at most a quarter of the slots plus the larger of a quarter and 16 for each of `-office-requests` (192 of the default 256), and may run all of them at once, where a registrable domain runs its quarter; their sends are never turned away only within that bound. Once 16 times `-office-requests` reaches three quarters of `-send-concurrency` (12 at the default 256), they can take every slot.

### Fair turns for slots

Request, signature check and send slots are shared fairly. When none is free, requests and sends wait in a queue per registrable domain, up to 2 seconds, and each freed slot goes to the next waiting domain in turn, however many requests or sends each has waiting: a busy post office gets no fewer turns than a quiet one, and no more.

Registrable domains that are not established are served in turn with the established ones while they hold less than a quarter of the slots; once they hold a quarter or more, freed slots go to established post offices first. So many domains made for the purpose delay a post office the gateway has long served by at most one freed slot, and no slot stays idle while anyone waits: on a new gateway, where every post office is new, they share all of them.

The waiting room is bounded and shared the same way. When it is full, a newcomer takes the place of the newest waiter of the domain with the most waiters of the same standing (established or not), if that domain has at least two more than the newcomer's; an established newcomer first takes the place of one of a domain that is not established and has more waiters than its own. So a few domains cannot keep it full.

### Pushes to tokens never accepted

Anyone can make handles of made-up tokens, and calls with invalid tokens count against the gateway at the push services. So pushes to tokens that Apple or Google never accepted a push to are limited:

- A registrable domain that is not established gets 10 such pushes an hour. A push that is accepted, or fails for a reason not of the token, gives its unit back, so the first pushes to the real devices of a new post office pass.
- A domain, established or not, whose pushes to such tokens were invalid more than a fifth of the time, of at least 20 within the current and the previous hour, gets one an hour until the share is below again.

Tokens that a push was accepted for are never held up. Refused pushes are answered `later` and counted in the log line of every ten minutes: `unproven_refused` for the first limit, `cut_refused` for the second.

Two kinds of pushes are not held up by the second limit:

- **Handles from before a restart.** Which tokens were accepted is in memory only: written down, it would say which devices were woken. So a handle made before the gateway started, or within a day after, is held up only once more than 100 pushes of its domain were invalid within the two hours. The time a handle was made is inside the handle, and nothing more is stored.
- **Security notices** of a post office of the directory. They warn a person that somebody takes over the address, and must not wait because of another person's tokens. Notices to tokens that turn out invalid are bounded: 20 an hour per registrable domain, and past that they wait like the rest.

The reference post office keeps its people from getting this far: a device with 3 invalid tokens in a day, or a person with 4, registers the next one later ([Limits](limits.md#push-tokens)). So the devices of one person alone hardly get past a fifth of 20.

## Post office keys

A post office whose request verified is known: its key is kept in `offices.db`, its requests need no lookup while its descriptor is valid, and the descriptor is fetched again in the background every 6 hours.

### Checking requests

Its requests carry the hash of their body in `DearPost-Body-SHA256`, so the gateway checks their signature from the headers alone, before it reads the body, and then reads the body within the post office's own limit:

- 12 checks and bodies at once per registrable domain for requests with a valid ticket;
- for requests without one, 4 apart from them, which wait for each other in turn per registrable domain, and for the gateway's check slots apart from the post office's requests;
- 5 seconds for a body.

A request whose nonce the gateway has seen, or whose nonce a request being checked carries, is refused first, before anything is spent on it, so copies of a request sent at once cost one check. The nonce of a request is recorded as soon as its signature verified, and freed if it did not.

Every check also takes one of 720,000 checks an hour (burst 24,000) of the post office's registrable domain, which a check that fails gives back, so that only the post office's own requests spend them. It also takes one of the gateway's check slots (twice the CPUs), shared fairly among registrable domains, established ones first.

### Tickets

Every authenticated answer that carried no valid ticket, or one that ends within a day, carries a ticket in `DearPost-Ticket`: an HMAC of the domain and an expiry 7 days ahead under a key derived from `handles.key`. The post office keeps it, in `push_tickets`, and sends it back.

With a valid ticket nothing of the connecting address or network is checked first, so that someone else on the post office's network, or behind the same address, cannot spend what it needs. A ticket is no credential: the request is still checked, and after 10 failed checks with tickets of one registrable domain (then one a minute) its tickets no longer get past the network's limits.

Each check pays its unit of the ticket's or the network's budget before it starts and gets it back when the request verifies, so that checks at once never overdraw a budget; checks that find it spent while others of the same payer are under way wait for them briefly.

### Requests without a ticket

Every other request is bounded per connecting network before it is verified:

- a request without a ticket, by the network's lookup budget, which each failed signature check spends;
- one of a post office the gateway does not know, or without the body hash, also by the address's requests an hour and at once, and 5 seconds for the body, which it sends before it takes a slot of its address.

IPv6 limits apply per /64, per /48 at four times and per /32 at sixteen times the allowance.

### Lookups

Lookups run in three pools, so that no kind of lookup can hold up another:

- First-time lookups: 24 at once, one at a time per registrable domain. The requests from one IPv4 /24 or IPv6 /64 may cause 60 lookups an hour (burst 5), those from one IPv6 /48 four times and from one /32 sixteen times that; a lookup that finds no post office counts as 4. The subdomains of one registrable domain get 60 first-time lookups an hour (burst 10), whoever asks, so that a wildcard domain that publishes a post office for every name cannot spend the global rate. Within those, 3,600 an hour (burst 60) over all networks; a lookup that finds no post office draws on a bucket of its own of the same size first, and gives back what it took of that rate, so that naming domains without a post office does not spend what new post offices need.
- Background lookups of known post offices, to refresh a descriptor or because it ended: 64 at once, one at a time per registrable domain, and at most 60 seconds of lookup time an hour per registrable domain. A refresh waits up to 30 seconds for a slot; requests meanwhile use the key the gateway has.
- Lookups after a request did not verify with the key the gateway has: 8 at once, charged like the failed check (to the ticket's registrable domain, or else the network), and for a known post office at most one every 10 minutes, never within 10 minutes of any other lookup of it.

Concurrent lookups of one domain share one result, and a domain whose lookup failed is not looked up again for a minute. An address whose lookups under one registrable domain fail 8 times within a minute gets no more lookups there for the rest of that minute. A request refused for a lookup limit is answered 429 with `Retry-After`; one that found every slot taken, 503.

### Key changes

A lookup never replaces the key of a known post office by itself. A new key that its domain publishes is accepted besides the known one for an hour, and becomes the office's key, in memory and in `offices.db`, only when a request verifies with it.

The keys it replaced stay accepted, and saved, for 7 days, so someone who controls the domain's DNS or web server for a while cannot lock the post office out, even soon after a real change of key. A domain may change its key at most twice within 7 days: a further new key is refused, not accepted at all, until 7 days after the first of those changes. So at most two past keys are ever accepted, and a takeover soon after a real change cannot push out the key the office changed to. Should more be kept all the same, the one that verified a request least recently goes.

If the office keeps signing with a past key, the gateway looks the domain up again, and once the domain publishes that key again, the office's next request brings it back, which is no change and always allowed, and drops at once the keys that were current after it and their changes: changes undone so do not count. That takes in a key the office moved to after a takeover: should whoever holds the domain bring back a key of its own from before that move, the office's new key is refused at once, while its key from before the takeover stays accepted for its 7 days. A post office that takes its own key back after a takeover may change its key again at once. So whoever holds the domain may change its key without limit as long as each change is undone; that is no loss, since whoever holds the domain controls it anyway.

Each step, and each refused key, is logged as a warning with the key fingerprints, at most once a minute per registrable domain; how many were left out is logged once the minute is over.

The other side of that overlap: a key the office stopped using because it leaked stays accepted for up to 7 days after the change. Whoever holds it can act as the post office at the gateway for that time, which spends only that post office's own limits and wakes only its own devices, and, with control of the domain's DNS or web server, can bring the key back.

## Abuse model

Anyone can open a connection and name any domain; anyone who owns a domain can run a post office. Every resource the gateway shares has a bound per consumer (address or network, registrable domain) in front of any global bound, and what consumers wait for is handed out in turn, not first come, first served. Global bounds delay only parties that are new or over their share; post offices that stay within their limits keep working. All tables are in memory and capped; a full table drops entries, it does not refuse requests.

| Resource | Who can use it, at what cost | Bound per consumer | Global bound | When it is full |
|---|---|---|---|---|
| Connections and TLS handshakes (with `-acme` or `-direct`; otherwise the reverse proxy's) | Any address: a TCP connection | 64 connections not kept at once per IPv4 address or IPv6 /64, 256 per /48, 1,024 per /32; 8 handshakes at once per address or /64, 32 per /48, handed out in turn; 10 s per handshake | 8,192 connections and as many handshakes; half the CPUs, at least one, computing handshakes at once, fairly per network | The network's oldest connection not kept is closed for the new one; when the gateway is full, the oldest connection not kept of the network (IPv4 address or IPv6 /48, and in a /48 its /64) that has the most of them (the first to have that many), so a flood from a few networks closes its own, or, when no network has more than two, the oldest connection not kept of all, so a new one lasts until as many have come after it as the gateway holds connections not kept (half of them once the kept ones reach their bound); a new connection is never refused |
| Kept connections (those that carried a post office's authenticated request, within these bounds; exempt from the network's limit; the others, authenticated ones over the bounds included, are not kept) | Authenticated post offices | An established registrable domain an equal part among the established domains holding some, 4 to 32; one that is not established 2 | Half of the connections (4,096); a quarter of that for domains that are not established | The domain holding the most gives its least recently used one back to its network's limit, if it holds at least two more than the domain asking (an established domain also takes from one that is not established and holds more) |
| Requests before authentication | Requests of unknown post offices, or without `DearPost-Body-SHA256`: a connection | 360,000 an hour (burst 2,000) and 16 at once per IPv4 address or IPv6 /64, four times that per /48 and sixteen times per /32; 5 s for the body, read before a slot is taken | 262,144 keys per tier; an idle one makes room and starts afresh | Only that network waits. Known post offices with a ticket are checked before any of this |
| Signature checks (about 0.25 ms each) | Any address naming a domain: one request whose nonce the gateway has not seen | With a valid ticket: 10 failures, then 60 an hour, per registrable domain of the ticket. Otherwise the network budget below: a failed check spends 1, paid before it starts. In every case 720,000 checks an hour (burst 24,000) per registrable domain, which only checks that verify spend, and at once 12 with a valid ticket and 4 apart from them without one | Twice the CPUs at once, in turn per registrable domain, established ones first; 100,000 domains of ticket failures tracked | 429 for that network, or 503 for that domain. Forgeries without a ticket take none of the slots or budgets of the post office's requests with its ticket; forgeries with a ticket of its that leaked take its slots and spend its ticket failures, then only the network's budget |
| First-time lookups | Any address naming any domain: one request | 1 at once per address and per registrable domain; 60 an hour (burst 5) per /24 or /64, 240 per /48, 960 per /32, failures count 4; 60 an hour (burst 10) per registrable domain | 24 at once; 3,600 an hour (burst 60), and a bucket of the same size that failed lookups draw on first | New post offices wait (503 or 429); known ones never use this pool. Spending the bucket of failures within an hour takes about 240 IPv4 /24 or 15 IPv6 /32 networks; only beyond it do failures delay new post offices |
| Network budgets | As above | — | 65,536 networks per tier; an idle one makes room | Only that network |
| Lookups after a bad signature | Any address naming a known domain: one forged request | 1 at once per address and per registrable domain; the network budget; one per known domain every 10 min | 8 at once | A post office that changed its key waits for a slot; its old key keeps working, and the background refresh finds the new key anyway |
| Background lookups of known offices | Known post offices only: the gateway starts them, at most one per domain | 1 at once and 60 s of lookup time an hour per registrable domain | 64 at once; 1,024 queued, 30 s each | Refreshes wait; requests use the key the gateway has. Only an office whose descriptor ended needs a slot to be served |
| Pending keys (looked up, no request verified yet) | Any address naming a domain that publishes a descriptor | The network budget | 4,096, an hour each | The oldest goes: that office is looked up once more |
| Known keys | Post offices whose request verified: a domain and its key | 64 per registrable domain | 20,000; a key used in the last 30 days is never evicted | A new office stays pending and is looked up once an hour; known offices are not touched |
| Failed-lookup memory | Any address: failed lookups | 8 failures a minute per address and registrable domain | 65,536 entries each; a random one makes room | One more lookup, charged to the network budget |
| Bodies of known post offices | Known post offices whose signature verified | Within the checks at once of their registrable domain (12 with a ticket, 4 without), 5 s each | — | 503 for that post office only |
| Request slots | Authenticated post offices | 8 signal and 4 registration requests at once per registrable domain, up to 8 of each waiting | 512, in turn per registrable domain; past 128 held by domains that are not established, established ones first; 512 waiting, 128 of them new, shared max-min fairly; 2 s wait | 503; the post office retries |
| Signal and registration rates | Authenticated post offices | 1,000,000 handles and 200,000 registrations an hour per registrable domain | Table of 100,000 domains each; an idle one makes room | Only that domain waits |
| Replay nonces | Authenticated post offices | Rate-derived quota per registrable domain, at most a quarter of the cache | 1,048,576 over two 20-minute generations | The older generation goes early; requests are still checked against the 5-minute clock window and the newer generation |
| Send slots per push service | Authenticated post offices with handles | A quarter (64) per registrable domain; waiting, as many as its requests under way carry, at least 64 | 256, in turn per registrable domain; past 64 held by domains that are not established, established ones first; 2 s wait | "Later" in 30 s for the signals that found no slot |
| Pushes to tokens never accepted | Authenticated post offices, with handles of any token | 10 an hour per registrable domain that is not established, only invalid ones spent; 1 an hour for any domain whose share of invalid ones is over a fifth, except security notices of listed post offices, and only past 100 invalid ones for handles from before a restart | 1,048,576 accepted tokens remembered; 100,000 domains of counts | "Later"; tokens a push was accepted for are not affected |
| Push service quotas | Authenticated post offices, through the send slots | One push per device and post office per 20-minute window; the signal rate and send share above | The send slots: at most 256 calls at once per service, about 100,000 to 300,000 a minute at usual latencies, below FCM's default 600,000 a minute per project; APNs publishes no total | "Later" with the service's wait (at least a minute for FCM's quota, 5 minutes when APNs throttles a device). A quota answer never opens the circuit breaker, because it may be about one device |
| Notices a person sees | Post offices the [directory](push-gateway.md#who-can-show-a-notice) lists | Per post office and device: one `letters` in 24 hours, three `security` in 24 hours | 1,048,576 notices; the older generation goes | An ordinary empty push instead, answered `sent`. A restart forgets the counts |
| Push windows and gone tokens | Authenticated post offices | One window per post office and device | 1,048,576 each; the older generation goes | A device may get one extra push; a gone token costs one more call |
| Circuit breaker per app | Push service failures only: errors that hold for every device, never answers about a token the sender chose | — | — | "Later" for that app until the service recovers |
| Locks | Every request | Work under the shared locks is constant time per request; sweeps of the capped tables run in the background once a minute | — | — |
| `offices.db` | The gateway process | — | One process at a time (`offices.db.lock`); at most `-max-offices` rows | A second process refuses to start |

Logs are bounded too: messages a request can cause are written at most once a minute per kind; the warnings about a changed domain key, at most once a minute per registrable domain and kind. None holds an address, a token or a handle.

## What the bounds leave

- Until a post office has a ticket, and while the tickets of its registrable domain have failed more checks than their allowance, its requests wait within their network's budget like anyone's.
- A post office on a shared network keeps the connections whose requests the gateway authenticated, within their bounds. While others fill the gateway, a new connection of it can be closed at once, before its first request is through, by a neighbour behind the same IPv4 address (a carrier-grade NAT, for example) or in the same IPv6 /48 with a few connections spread over other /64s; it is then opened again. A neighbour in one other /64 of the /48, or on another address of the same IPv4 /24, closes its own connections first. The post office's kept connections survive.
- A stalled TLS handshake holds only its own connection and one of its network's 8 handshake slots, until the 10-second handshake timeout: there are as many handshake slots in all as connections. The computing of handshakes, a key exchange and a signature each, takes at most half the CPUs, at least one. Its places go:
  1. first to handshakes resuming after the certificate lookup, once each, so that one under way signs before others start;
  2. then to the networks (IPv4 addresses or IPv6 /48s) holding connections of established post offices kept, until they hold half the places, rounded down, but at least one, so that with a single place (up to three CPUs) they take it whenever they wait;
  3. then to handshakes alone of their network, first come, first served;
  4. and then to the other networks in turn.

  A post office opening a connection waits for a few handshakes, not for a flood from networks that keep several going, nor for clients that send their hello a byte at a time. Behind a large botnet's handshakes, one at a time from each of many networks, it waits its turn like any other.
- A new subdomain post office of a registrable domain whose first-time lookups someone else spends waits up to an hour.
- Post offices under one private public suffix (home post offices on `duckdns.org`, say) share the limits of one registrable domain, whoever else runs one there. One name takes at most a quarter of them, but a few names made for the purpose can take them all; a home post office on a domain of its own is not affected.
- A ticket that leaked, used together with forgeries sent from the post office's own network (its IPv4 /24 or IPv6 /64, whose lookup budget the gateway falls back to), can keep the post office's requests from that network refused: the leaked ticket's failures spend its registrable domain's allowance (10, then 60 an hour), so its own ticket no longer gets it past the network's budget, which the forgeries spend. It lasts while both go on, at most until the leaked ticket expires 7 days after it was issued; from any other network the post office is not affected.
- A key a post office stopped using stays accepted for up to 7 days ([Key changes](#key-changes)); whoever holds it can spend only that post office's limits.
- A post office that changes its key a third time within 7 days, or whose domain someone took over for two changes it has not undone, waits for its new key to be accepted until 7 days after the first change; its past keys keep working meanwhile. How changes undone by taking a past key back count is on [Key changes](#key-changes).
- On a new instance, anyone who sends 100 handles of another master secret before any of the instance's own arrive raises the warning about `handles.key`; it is a log line, and changes nothing.
