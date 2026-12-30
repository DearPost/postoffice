# Testing

What the tests cover, and how to run the tests that are skipped by default or need Docker. The command for the full suite is in the [README](../README.md#test).

- [The full suite](#the-full-suite)
- [Many accounts](#many-accounts)
- [Timing probes](#timing-probes)
- [Old email](#old-email)
- [Postfix in Docker](#postfix-in-docker)
- [Real resolvers](#real-resolvers)
- [The watcher](#the-watcher)

## The full suite

The tests run several post offices on loopback and send letters between them. The key transparency tests also run a dishonest office that forks its log, hides or swaps keys, breaks a promise or rebinds an address behind its owner's back, and check that clients, owners and witnesses catch it. The push tests run a gateway in front of fake APNs (HTTP/2) and FCM servers and wake devices end to end on a fake clock.

## Many accounts

`TestFairWithManyAccounts` loads the checks of hosted domains in several ways; [Time and turns](hosted-domains.md#time-and-turns) describes the loads and what they show. It runs 100 to 300 accounts per load (a quarter of that under `-race`).

Set `DEARPOST_FAIR_ACCOUNTS` to run more, for example 3000 with `DEARPOST_FAIR_SHAPE=lookups` and `DEARPOST_FAIR_HOURS=20`. Other variables:

- `DEARPOST_FAIR_SHAPE` runs one load alone: `lookups`, `lookups-busy`, `counting`, `counting-scaled`, `counting-scaled-busy`;
- `DEARPOST_FAIR_CHURN=0` keeps the lookup loads' claims in place;
- `DEARPOST_FAIR_UNLIMITED=1` lifts the daily limit on adding claims.

## Timing probes

Some tests ask whether the time of an answer shows a recipient's device or a block (`Hide` in their names). They always send all their requests and fail when one is not answered as it should be: a probe whose requests are refused would compare refusals and find nothing. `TestProbedRequestsTakeWriter` also checks that these requests wait for the database's writer, which is what could show the device.

The times themselves are judged only with `DEARPOST_TIMING=1`: on a busy machine the scheduler decides them as much as the office does. Run this on a quiet machine, without the race detector. It takes more than 10 minutes, where `go test` gives up by default:

```bash
DEARPOST_TIMING=1 go test -count=1 -timeout 30m -run 'Hide|StepCounts' ./internal/office
```

## Old email

The old email tests deliver old email over LMTP and SMTP with STARTTLS and open it with a client device, and exercise the policy, milter and socketmap servers, first-letter budgets, acceptances, reports between offices and claim limits. The SMTP and LMTP engine has conversation tests and fuzz tests for its parsers and for whole SMTP and milter sessions:

```bash
go test ./internal/smtpd -run '^$' -fuzz FuzzSession -fuzztime 1m
go test ./internal/smtpd -run '^$' -fuzz FuzzMilter -fuzztime 1m
```

## Postfix in Docker

A further test runs Postfix 3.7 from Debian 12 in Docker in front of an office, configured as [Postfix in front of the office](old-email.md#postfix-in-front-of-the-office) says, and checks that the office and its clients read every message it takes as Postfix and its filters did: bare CRs, odd and long field names, long lines and mass mail. It builds a Docker image from Debian packages, so it runs only when asked:

```bash
DEARPOST_POSTFIX=1 go test ./internal/postfixtest
```

## Real resolvers

`go test ./internal/resolver -run TestRealResolvers` runs BIND 9.20 and Unbound 1.22 (Debian 13) in Docker, with and without a cache, against a test name server. It checks that without a cache no other lookup leaves anything a later one is answered from (chains of 1, 9 and 12 CNAMEs, and a chain answered too slowly for the office), and that every answer has a TTL of 0.

It also runs two setups with a cache that a TTL alone did not show:

- BIND without a cache forwarding to BIND with one, which answers from that cache with a TTL of 0;
- BIND keeping negative answers for at least 90 seconds (`min-ncache-ttl 90`) from a zone whose SOA MINIMUM is 0, which a negative TTL taken as the lower of the SOA record's TTL and its MINIMUM would show as 0.

After the zone changes, the answers of these two are not shown fresh, while those of BIND and Unbound without a cache are, with the new records.

With `DEARPOST_DOCKER_INTERNET=1` it also runs the probe twice in a row, with a walk from the real root servers: both pass for BIND without a cache (and for Unbound without one), and both fail for BIND and Unbound with a cache and for BIND with a negative cache. BIND forwarding to a cache may pass it, which is why answers must also be shown fresh ([Fresh answers](hosted-domains.md#fresh-answers)). Lookups of real names through BIND without a cache are shown fresh.

## The watcher

`internal/watch` tests the rules of `dearpost-watch` ([Watching post offices](watch.md)) with two watchers on a fake clock, and then the whole of it with two real post offices behind TLS: an office stops, its log stands still, a disk fills up, the mail fails and comes back, the server that writes goes away. The emails are compared word by word. An office that is due closes an epoch of its log within seconds of real time, so these tests take about 3 minutes. `DEARPOST_WATCH_LOAD=1` measures what an hour of watching costs, and `DEARPOST_WATCH_OFFICE_LOG=1` shows the logs of the offices.
