# Hosted domains

A post office can host domains for their owners (PROTOCOL.md section 5.3). This page covers how the office checks a hosted domain's records, when it suspends a domain or passes it to another owner, and the two DNS resolvers those checks need, with a BIND setup for the counting one.

- [Hosting a domain](#hosting-a-domain)
- [Another owner without closing addresses](#another-owner-without-closing-addresses)
- [Suspension and takeover](#suspension-and-takeover)
- [The two resolvers](#the-two-resolvers)
  - [The counting resolver](#the-counting-resolver)
  - [The lookup resolver](#the-lookup-resolver)
- [Fresh answers](#fresh-answers)
- [Runtime proof](#runtime-proof)
  - [When the office probes](#when-the-office-probes)
  - [What it logs](#what-it-logs)
- [Checks put off](#checks-put-off)
- [Time and turns](#time-and-turns)
- [What a claimant learns](#what-a-claimant-learns)
- [Setting up BIND](#setting-up-bind)
- [Unbound](#unbound)

## Hosting a domain

A domain hosted for someone with an address here is added from the app (`/v0/domains`, PROTOCOL.md section 5.3), which shows the TXT and SRV records to publish. A TXT ownership record and an SRV record are enough, no web server on the domain. `-max-hosted-domains` and `-max-hosted-addresses` limit the domains one address may host and the addresses of a hosted domain. The addresses of the owner's own account there have a limit of their own ([Limits](limits.md#what-a-person-has-and-when-more-comes-back)).

## Another owner without closing addresses

A domain passes to another person who has an address on it, in one of two ways, and then nobody's address on it is closed. The new owner gives out its names from then on.

**Handed over.** The owner names an address in use on the domain (`POST /v0/domains/{domain}/hand-over`). The claim keeps its token, so the DNS records stay as they are, and open grants stay valid. All devices of both hear of it at once, the one that asked too, as its answer may have been lost. It works while the domain is served or suspended, and `-max-hosted-domains` does not refuse it for the new owner. It is refused while the address of either is being rebound or the new owner's is being deleted. The status of a domain tells its owner whether anybody else has an address on it (`others`), so that the app can offer this before they delete their own.

**Without an owner.** When the owner deletes their address, the domain is served on, and nobody gives out new names. Somebody with an address on it claims it like any domain and publishes their own TXT record; the old one may stay beside it, and should, so that the domain is served without a gap. The domain passes to them after the same 72 hours of checks as a takeover ([Suspension and takeover](#suspension-and-takeover)), with fresh answers of the zone's own name servers, but the zone need not be signed. The status of their claim says so (`ownerless`), and nobody else's does. Everybody else waits until the domain is suspended, as before. A domain without an owner on which nobody has an address any more is dropped, and is then free to claim.

An unsigned zone is enough here because there is nothing to win. Whoever could answer for the zone at each of 13 random times over three days, and has an address that the last owner gave them, would gain the right to give out names nobody has. They could do that already, by pointing the domain at an office of their own. No address is closed, no letter is readable, and nobody loses the domain. Handing out names nobody has yet is all an owner can do: the addresses in use belong to their identity keys.

## Suspension and takeover

The office rechecks the records daily and suspends a domain whose records are gone for 3 days.

A suspended domain passes to another owner only after the office has found that owner's records in place in every 6-hour slot of 72 hours, at a random time of each slot that it picks, the slots starting at a random time that nobody is shown. A failure starts again, and checks the claimant asks for do not count.

The previous owner's addresses are then closed:

- senders get `410 address-closed` (never "ordinary email");
- letters waiting for them come back as `closed`;
- their devices may leave a signed move pointer for 30 days, which senders get until 90 days after the closure;
- their devices may change to another address of the office at any time, which leaves such a pointer too, or delete the address. The change uses up no place, and no change either, once for each address and only if it did not hold a place for the own domains of its account ([Limits](limits.md#what-a-person-has-and-when-more-comes-back)).

If the domain comes back to its previous owner, by a claim or by a hand-over, their addresses are served again.

A rebind of an address on the domain ([Rebinding an address](addresses.md#rebinding-an-address)) stays on hold while the domain is suspended and after it passed on, and the person can look their own address up and cancel it all that time.

Only answers validated by DNSSEC through the office's own resolver, and shown to be what the zone's own name servers serve at that moment, count toward a suspension or a takeover ([The counting resolver](#the-counting-resolver)). So a domain whose zone is not signed is never suspended or passed to another owner, but for one without an owner ([above](#another-owner-without-closing-addresses)).

The owner's devices are alerted at once when the domain is suspended, when another owner's records begin to check out for it and when it passes. An owner whose own address is on the domain gets no alert when it passes: that address is closed with it, and their app says that the domain has a new owner as soon as the office answers it `410 address-closed`. The owner's domain status lists the records of other claims published for the domain.

## The two resolvers

Hosted domains are checked through two resolvers. Their flags are in [Configuration](configuration.md#hosted-domains-and-dns).

### The counting resolver

The counting resolver (`-dns-resolver`) answers the only checks that can suspend a domain or pass it to another owner, and those that decide whether a suspended one comes back: the office's own scheduled checks of a domain it serves or has suspended, and of the claims that wait for a suspended domain.

If you take the counting resolver away, no domain is suspended or passed on any more. One that was suspended before comes back once the office's own check finds its owner's records through the lookup resolver, also while someone else claims it: that claim could not succeed without a counting resolver, and must not keep the owner out.

Each of these answers must come from the domain's name servers at the moment of the check. It must never come from a cache that someone else's lookup could have filled: whoever makes a resolver look up a name picks the moment it fetches the record, and can keep a record of theirs in the zone for just that moment. A claimant can do that:

- by pointing the TXT name of a domain of their own at the victim's through a chain of CNAMEs and asking for a check of it;
- by answering slowly so that the office gives up while the resolver goes on.

So the counting resolver validates DNSSEC and keeps nothing in its cache, and every answer it gives has a TTL of 0. It recurses from the root itself: no `forwarders`, no `forward` or `static-stub` zones, never the host's resolver. It serves the office alone, on the office's loopback, and must not be the resolver of the host, of the container or of a mail server: a mail server's spam filter looks up names from any mail it receives.

### The lookup resolver

The lookup resolver (`-dns-lookup-resolver`, by default the system resolver) answers every lookup that someone with an address here can cause: the checks the app asks for, and the scheduled checks of claims on a domain that nobody holds or that another owner holds.

A CNAME at the owner name does not count with the system resolver either: the office asks it for one. It asks for full names, with the final dot, so that no search domain of the host is tried.

Its answers show what the records look like and activate a domain nobody holds. They never suspend a domain, never count as a failure and never move a claim toward a takeover.

A check the owner asks for may bring their suspended domain back at once, but only while nobody else claims the domain. While any other claim of it exists, the owner's check does not bring it back; it only brings the office's own check forward, which decides. Otherwise the office's own check follows within about 20 minutes and decides, and suspends the domain again if the owner's records are not there.

## Fresh answers

A resolver that forwards to another resolver with a cache answers from that cache with a TTL of 0; nothing in its answer shows it. So the office does not take a TTL of 0 as proof: an answer counts only if it is fresh, that is, record for record what the zone's authoritative name servers serve right then.

The office asks them itself, after the resolver answers. It walks from the root servers down the referrals to the zone and compares the resolver's answer with theirs: the same chain of CNAMEs and the same records. The walk:

- goes over TCP, with no cache;
- follows only referrals that go down toward the name, at most 12 referrals and 40 queries a lookup and 3 seconds a query;
- does not wait for a server that has not answered within a second: the next one is asked meanwhile;
- when none of the name servers given with addresses answers, looks up those given without and asks them.

Two answers that both find no records are the same, NXDOMAIN and NODATA alike, as a zone signed with compact denial of existence (Cloudflare's, for one) answers BIND, which sets the DO bit, NODATA where it answers the walk NXDOMAIN.

BIND still does the DNSSEC validation; the walk only shows that what it validated is still what the zone serves. So a record someone kept in a zone for a minute, while they had a cache somewhere on the resolver's path fetch it, counts for nothing once it is gone from the zone. An answer that differs from the zone's, or that the zone's servers do not confirm, neither passes a claimant nor fails an owner. A check that brings a suspended domain back needs fresh answers but not validated ones: it takes the domain from no one.

The walk asks over TCP only, so the office needs outbound TCP to port 53 of the root servers and of the zones' name servers. A zone whose name servers do not answer over TCP (RFC 7766 requires them to) never counts: its domain is never suspended, brought back by the office's own checks or passed to another owner, and its checks are put off and back off ([Checks put off](#checks-put-off)).

## Runtime proof

The office believes the counting resolver only while it shows both properties, DNSSEC validation and an empty cache. The resolver must:

- answer the root zone's DNSKEY records with the AD bit and a TTL of 0;
- answer a random name under the root (`dearpost-probe-<random>.`) with NXDOMAIN, the AD bit and an SOA record whose own TTL is 0;
- answer SERVFAIL for `-dns-resolver-broken-name`.

The office's own walk must also reach the root servers.

The root zone's SOA record would not serve for the first property: BIND keeps the SOA and NSEC records that come with a validated negative answer for their full TTL, whatever `max-cache-ttl` says (BIND 9.18 and 9.20 alike), so after the probe's random name the root SOA record is answered from that cache with a TTL of a day. The DNSKEY records stay at a TTL of 0.

Each answer that counts must also have a TTL of 0 on every record it used: each CNAME, the records found, or the SOA record of a negative answer (its own TTL, whatever its MINIMUM field says; a negative answer without one never counts). It must also be fresh ([Fresh answers](#fresh-answers)).

### When the office probes

- It probes at start, again every hour while the probe passes and every minute while it fails.
- A probe that gets no answer, or whose walk fails, keeps the last result. Once the walk has failed in 3 probes in a row the office cannot show any answer fresh, so the result is bad until a walk succeeds again.
- At start the office waits up to 45 seconds for the resolver, which may be starting with it: while the resolver refuses the connection or does not answer, it probes again every second.

### What it logs

Each failed walk of a probe logs an error, and so do the change to a bad result, a resolver that has not answered within the 45 seconds of the start, and a resolver that answers but fails the probe at start. The first passing probe, and a passing probe after a bad result, log at info that the checks count; later passing probes log nothing.

## Checks put off

A check whose answers cannot count changes nothing: the claim keeps its state, its failures and its run of checks toward a takeover, and shows the same problem. It neither passes a claimant nor fails an owner, so it can never suspend anyone. This happens:

- when the counting resolver is not proven;
- when an answer has a TTL above 0 or is not shown fresh;
- when the counting resolver does not answer at all. A lookup that fails is the zone's failure only if the resolver still answers a query for the root zone's SOA record and did not refuse the connection, so a restart of the resolver does not start a claimant's 72 hours again.

When the office is the cause (no proof, an answer from a cache, the resolver down, the round out of time), the check is made again in about 15 minutes (a claim in a run, within its slot).

When the zone is the cause (its servers serve something else or do not answer the walk, or a lookup fails for now), the claim's checks back off: 15 minutes, then 30, doubling up to the usual wait (a day for a served domain, 6 hours for a suspended one, a slot for a claim waiting for one). A claim in a run is checked again within its slot at most 3 times in a row; the first check that decides ends it.

Every check round that puts checks off logs their number, and `Office.DomainCheckStats` counts them:

| Counter | Checks put off for |
|---|---|
| `Unproven` | No proof of the counting resolver. |
| `Cached` | Answers with a TTL above 0. |
| `Unfresh` | Answers that differ from what the zone's servers serve. A warning: a zone may have changed between the two lookups. |
| `WalkFailed` | Walks that the zone's servers did not answer over TCP in time. |
| `Unreachable` | The counting resolver does not answer. |

All but `Unfresh` log an error, as the operator must act on them: `WalkFailed` for many zones at once means that the office cannot reach name servers over TCP.

## Time and turns

A check takes at most 30 seconds in all, both lookups, the walks and asking whether the resolver still answers included; an answer not shown fresh ends it at once. Lookups through the lookup resolver, which count for nothing, get 10 seconds. 16 checks run at a time, in rounds of at most 45 seconds a minute.

The checks that may count go first, by kind, in this order:

1. an owner's check that may bring a suspended domain back while another owner's claim is in a run toward a takeover, so a takeover never beats the owner's restore;
2. the checks of such runs;
3. the claims waiting for a suspended domain to start one;
4. the checks of the other served and suspended domains.

4 of the 16 workers are kept for them: the scheduled checks of other claims, which anyone with an address can cause, never keep them from their time.

Within each kind the checks due are shared out between registration accounts (an address without one counts on its own): the accounts whose last check started longest ago go first, one claim each. The checks of an unverified claim whose zone's servers do not answer back off as above, however young the claim. An account adds at most 10 claims a day, or `-max-hosted-domains` if that is more (`429 rate-limited` beyond), so removing claims and adding them again does not keep them checked every 15 minutes.

`TestFairWithManyAccounts` loads the checks in several ways for 13 hours ([Testing](testing.md#many-accounts)):

- accounts each holding 6 claims on zones that never answer the lookups and adding claims as often as allowed, with and without the claimant's own account among them;
- accounts each holding 9 suspended domains on zones whose name servers never answer the walk, whose checks may count and each hold a worker for the whole check;
- that load again on an office with 4 workers, 1 kept, and 64 due claims loaded at a time, where 300 accounts weigh as several thousand do on the real limits.

In each, a claimant waiting for a suspended domain gets each of their checks within about a minute of its time, and their run toward the takeover never starts again. Those lookups do take turns: with thousands of such accounts, the first check of a new claim on a domain nobody holds may come some minutes late.

## What a claimant learns

The walk asks the zone's own name servers, so a claimant who runs them sees when the office checks the claim. A check of a run falls at a random time in the first 5 hours of its 6-hour slot, so each check seen places its slot's start within the 5 hours before it, and after a few the claimant knows the slots, though never the time of the next check within its 5 hours. To pass, the records must therefore be in place at least 5 of every 6 hours for 72 hours. This is accepted.

A claimant who does not run the zone's name servers learns less. The app shows a failed check's problem at once, but a check that passes after it, the first of a run, changes nothing the app shows; the failure gives way to the waiting problem at a random time within the following 6 hours, unless a check fails meanwhile.

While the counting resolver is not proven, the office's own checks bring no suspended domain back. An owner whose domain someone else claims stays suspended until the operator fixes the resolver (and the domain passes to no one meanwhile); without another claim, a check the owner asks for brings it back.

## Setting up BIND

The counting resolver is BIND, 9.20 recommended (9.18 works the same; start `named -4` on a host without IPv6):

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
    servfail-ttl 0;
    stale-answer-enable no;
    stale-cache-enable no;
    prefetch 0;
    synth-from-dnssec no;
};
```

`servfail-ttl 0` keeps no SERVFAIL either: by default BIND answers a name that just failed with SERVFAIL from a cache for a second, so a check could be failed by a lookup someone else caused a moment before.

Then start the office with `-dns-resolver 127.0.0.1:5300`. With Docker, run the resolver in the office container's network namespace (`docker run --network container:<office> ...`), so that it is on the office's loopback.

With these settings BIND 9.18.49 answered all of 84 queries for 28 names (3 rounds, 20 seconds each at most): every positive and negative answer with a TTL of 0 and, in signed zones, the AD bit, and `dnssec-failed.org` with SERVFAIL in 0.5 to 3 seconds. The same queries through BIND with a 5-minute cache gave the same answers, so working without a cache costs nothing in reliability. [Testing](testing.md#real-resolvers) describes the test that checks these setups.

## Unbound

Unbound is not supported as the counting resolver. With `cache-max-ttl: 0` and `cache-max-negative-ttl: 0` it keeps nothing, but it does not resolve reliably without its cache: in the same test Unbound 1.17.1 and 1.22.0 left 7 to 17 of the 84 queries unanswered, among them half of those for `dnssec-failed.org`, against 2 with a 5-minute cache. The office notices: its probe fails and no check counts. Unbound, or any other resolver, serves well as the lookup resolver.
