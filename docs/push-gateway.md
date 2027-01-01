# Push signals and the push gateway

How the post office wakes devices that are not connected, and how to run the push gateway, a separate program in this repository. The gateway's limits per post office and its abuse model are on [Push gateway limits](push-gateway-limits.md).

- [How the office signals devices](#how-the-office-signals-devices)
- [Notices](#notices)
- [What the gateway learns](#what-the-gateway-learns)
- [The push gateway](#the-push-gateway)
- [Who can show a notice](#who-can-show-a-notice)
- [Starting the gateway](#starting-the-gateway)
- [Flags](#flags)
- [Behind a reverse proxy](#behind-a-reverse-proxy)
- [Handles the gateway cannot serve](#handles-the-gateway-cannot-serve)

## How the office signals devices

A device that is not connected is woken with an empty push through a push gateway when something is stored for it. The app then fetches it silently and shows it at the delivery hour. The office never sees push tokens, only opaque handles. `-push-gateways` names the gateways it signals through ([Configuration](configuration.md#push-signals)); the default is the gateway of the DearPost apps.

When an envelope or a return is stored for a device that has a push handle, the same database transaction puts the device into a push outbox (at most one entry per device). A background sender turns due entries into signals to the gateway, at most 100 handles a request and 6 requests at once, and applies the answer per handle:

- `sent` clears the entry;
- `gone` drops the handle;
- `later` waits as told.

Once an entry has had three unsuccessful attempts in a row (`later` answers or failures), every further `later` waits at least as long as a failure would, so an outage of a push service does not keep the office signalling every few seconds. Failures are retried with exponential backoff up to 30 minutes; an entry that could not be sent in 24 hours is dropped, and the device gets its items at its next fetch. An entry with a [notice](#notices) is kept for 7 days, as long as the letter it speaks of.

A device with an open stream gets a minute's grace before it is woken, and a device that fetched meanwhile is not woken at all. Items passed straight to a connected device never cause a signal.

Devices get the gateway descriptors from memory. The office fetches them again every half hour in the background, and after a failed fetch waits from 5 seconds, doubling up to 5 minutes, before the next one.

## Notices

iOS delivers no background push to an app that its owner swiped away. Two signals therefore carry a notice, a push the person sees (PROTOCOL.md, sections 11.7 and 11.8):

- **`letters`**, silent: a letter or an old email waited 24 hours and no device of the address fetched it. One per absence, to each active device it waits for.
- **`security`**, with sound: a device has not fetched a security warning 25 minutes after it was stored. These warnings are a rebind asked for, a device added, someone else's claim to the person's domain, and a deletion of the address asked for: what the person still has days to stop. What has already happened gives none. One per warning and device.

The due time, and the mark that a notice was given, are kept on the waiting item and leave with it: the office keeps nothing about when a person was last here. An index finds what is due, at most 100 items at a time. Right before each attempt the office checks that the notice is still true. A blocked sender's letter causes none, and no sender can see that a notice was given.

The gateway shows a notice only for a post office that the [post office directory](https://github.com/DearPost/protocol/blob/main/directory/README.md) lists, also on the domains it hosts for their owners. An office outside the directory asks all the same: its signal then wakes the app once more, without anything a person sees. A post office without a gateway gives no notices.

## What the gateway learns

- At each signal: the domain of the post office, the push token, platform and app of a device, the time, and whether the signal carries a notice, and which.
- Never: an address, a name, a sender, how many letters wait, or anything of a letter.

It stores no table of devices ([below](#the-push-gateway)). Apple and Google see that the app is woken and when, and for a notice which of the two texts it shows.

## The push gateway

Only the publisher of an app can push to it, so each app has a push gateway that any post office can use (PROTOCOL.md, section 11). The gateway keeps no table of devices: the handle it issues is the push token encrypted to itself and bound to the post office domain.

On disk it keeps its two secrets and the public domain keys of the post offices it has served (`offices.db`), so a restart needs no lookups. Everything else is in memory and bounded: rate limits, replay nonces and, under keyed hashes, the last push and the last notices per post office and device and the tokens Apple or Google reported as gone. With `-directory-url` it also keeps the newest post office directory (`directory.cbor`).

## Who can show a notice

Any post office can have the gateway wake the apps of its own people with an empty push. A [notice](#notices) is something a person sees in the name of the app, so the gateway shows it only for a post office that the directory lists (PROTOCOL.md, section 11.5). For any other, the signal goes out as an ordinary push, on Android with normal priority. The answer does not tell the post office which it was; the log counts such notices as `notices_unlisted`.

- The gateway compares the domain key that verified the request with the `domain_key_fingerprint` of each entry. So a domain hosted for its owner has the notices of the post office that hosts it, and whoever takes over a listed domain name without its key has none.
- It asks for the directory at the start and then about once an hour, with a conditional GET. A post office taken off the list loses its notices then.
- It accepts a directory as the apps do: signed by two of the keys in `-directory-keys`, within its validity, and newer than the one it has.
- The newest one it accepted counts until a newer one replaces it, also when no post office has confirmed it for weeks, after its validity ended, while the server does not answer, and after a restart. A failed fetch is logged at most once an hour.
- Without the two flags no post office can show a notice, not even your own, and the gateway says so at the start. So it is while it has not fetched its first directory; it then tries again every minute.

## Starting the gateway

Create the two secrets once, then start the gateway:

```bash
go build ./cmd/pushgateway
./pushgateway -init -keys ./push-keys   # prints the public key to pin in the apps
./pushgateway -url https://push.example.org -keys ./push-keys -client-ip-header X-Real-IP -trusted-proxies 127.0.0.1 \
  -apns-key AuthKey_ABC123DEFG.p8 -apns-key-id ABC123DEFG -apns-team-id TEAM123456 -apns-topics app.example.ios \
  -fcm-credentials service-account.json -fcm-apps app.example.android \
  -directory-url https://dearpost.org/v0/directory -directory-keys ../protocol/directory/keys.txt
```

A normal start never creates keys and fails if either file is missing: a new master secret would make every handle that post offices hold dead, and a new signing key would not match the key the apps pin. Restore lost files from the backup. The start log shows the fingerprint of the signing key; the full key is also in the descriptor at `/v0/descriptor`.

To run the gateway in Docker, see [Docker](deploy.md#docker).

## Flags

Every flag except `-init` can also be set with an environment variable, for example `DEARPOST_PUSH_URL` or `DEARPOST_APNS_KEY`.

| Flag | Meaning |
|---|---|
| `-url` | Public origin of the gateway. It appears in the signed descriptor and must match what post offices are configured with. |
| `-listen` | HTTP address behind a reverse proxy (default `:8080`). |
| `-acme` | Serve HTTPS on :443 with Let's Encrypt for the `-url` host instead. |
| `-init` | Create `gateway.key` and `handles.key` in `-keys`, print the public key, and exit. Never overwrites a secret: refuses if both files exist, and finishes an `-init` that a crash stopped between writing the two. |
| `-keys` | Directory with `gateway.key` (signing key; apps pin its public key) and `handles.key` (master secret of all handles and sealing keys). Back up both; every instance behind one URL needs the same two files. |
| `-data` | Directory for `offices.db`, the keys of known post offices, and `directory.cbor`, the [post office directory](#who-can-show-a-notice) (default: the `-keys` directory). Give each gateway process its own: a second process on the same directory refuses to start. `offices.db` is a cache of public keys: if SQLite finds it damaged, it is moved aside as `offices.db.broken-<time>` and a new one started. Any other error, such as a missing permission, is logged with what to check, and the gateway runs with the keys in memory only, looking post offices up again as their requests come; the file is left as it is. |
| `-apns-key`, `-apns-key-id`, `-apns-team-id` | The APNs token signing key (.p8), its key id and the team id. |
| `-apns-topics` | Bundle ids of the iOS and macOS apps, comma-separated. |
| `-apns-sandbox` | Also accept development builds. |
| `-fcm-credentials`, `-fcm-apps` | The Firebase service account key file and the Android package names. |
| `-directory-url`, `-directory-keys` | Where the post office directory is fetched, and the file with the public keys that sign it: `directory/keys.txt` of the protocol repository. Set both or neither; without them [no post office can show a notice](#who-can-show-a-notice). The directory is public, but only its signatures make it count, so a mirror serves as well. |
| `-window` | At most one push to a device per post office within this time (default 20 minutes). |
| `-send-concurrency` | Sends at once to each push service (default 256). |
| `-office-signals-per-hour`, `-office-registrations-per-hour`, `-office-requests`, `-office-register-requests`, `-office-nonce-quota`, `-office-requests-per-hour` | Limits per registrable domain of a post office (see [Limits per post office](push-gateway-limits.md#limits-per-post-office)). `-office-requests-per-hour` is at least 120, so that each name under a private suffix gets a quarter of its burst, a thirtieth of it. |
| `-max-verifies` | Request signature checks at once over all post offices (default twice the CPUs the process may use). |
| `-max-offices` | Post office keys kept (default 20,000, about 2 KB each in memory). A key used in the last 30 days is never evicted for a new one. |
| `-max-offices-per-domain` | Post office keys kept for the subdomains of one registrable domain (default 64). |
| `-lookups-new`, `-lookups-known`, `-lookups-refetch` | Post office lookups at once: first-time (default 24), of known post offices in the background (64), and after a request did not verify with the key the gateway has (8). |
| `-lookups-per-address` | Lookups at once for the requests of one address (IPv6: /64; default 1). |
| `-network-lookups-per-hour`, `-network-lookup-burst`, `-failed-lookup-cost` | Lookups an hour that the requests from one IPv4 /24 or IPv6 /64 may cause (default 60, burst 5; four times that per IPv6 /48, sixteen times per /32); a lookup that finds no post office counts as 4. |
| `-new-offices-per-hour`, `-new-office-burst` | First-time lookups an hour over all networks (default 3,600, burst 60). |
| `-failed-lookups-per-hour` | First-time lookups an hour over all networks that may find no post office before they count against `-new-offices-per-hour` (default 3,600, burst as `-new-office-burst`). |
| `-new-offices-per-domain` | First-time lookups an hour of the subdomains of one registrable domain (default 60, burst 10; at least 24, so that each name under a private suffix gets a quarter of the burst). |
| `-office-lookup-seconds-per-hour` | Lookup time an hour of the known post offices of one registrable domain (default 60 seconds, burst half of it). |
| `-lookup-timeout` | Longest time one lookup may take (default 5 seconds). |
| `-client-ip-header` | The header in which the reverse proxy passes the client's address, for example `X-Real-IP` or `X-Forwarded-For`. Required behind a proxy, with `-trusted-proxies`. |
| `-trusted-proxies` | Addresses or CIDR ranges of the reverse proxies, comma-separated. The header is read only on connections from them; from anywhere else it is ignored. |
| `-direct` | Clients connect to `-listen` without a reverse proxy. Without `-acme`, the gateway refuses to start unless `-client-ip-header` or `-direct` is set: behind a proxy without the header, every post office would share the proxy's rate limit. |
| `-max-connections`, `-max-connections-per-network` | With `-acme` or `-direct`: connections at once (default 8,192; the process needs as many open files), and per IPv4 address or IPv6 /64 those not kept (see [Abuse model](push-gateway-limits.md#abuse-model); default 64; four times that per /48, sixteen times per /32). |
| `-max-handshakes`, `-max-handshakes-per-network` | With `-acme`: TLS handshakes at once (default as many as `-max-connections`, so that a stalled handshake holds only its own connection and one of its network's handshake slots), and per IPv4 address or IPv6 /64 (default 8; four times that per /48). Handshakes computing at once are half the CPUs, at least one, handed out fairly per network (IPv4 address or IPv6 /48); a handshake holds that place only while it computes, never while it waits for the client. |
| `-blocked-offices` | Post office domains that are refused, with their subdomains: `example.org` blocks `a.example.org` too. |
| `-peer domain=url` | Reach a post office at a fixed URL (tests, private networks). Without it the gateway connects only to public addresses. |

## Behind a reverse proxy

Behind a reverse proxy, pass `/v0/` through, set the client address header, and turn off access logs.

The header must hold the address that the proxy clients connect to saw: with `X-Real-IP` that proxy sets it; with `X-Forwarded-For` every proxy appends the address it was reached from. List every proxy in `-trusted-proxies`: the gateway takes the rightmost address in the header that is not one of them.

The push window, the bounds on notices and the dead-token table live in the memory of one process. When several instances serve one URL, route requests by the `DearPost-Office` header so that each post office always reaches the same instance.

## Handles the gateway cannot serve

A handle for an app or platform the gateway is not configured for is answered `later` with a 15-minute wait and a warning in the log, never `gone`, so a configuration mistake loses no device once fixed. So is a handle made with another `handles.key`, for example when an instance was started with the wrong file.

Any post office can send such a handle, so one is noted at Info level with the master id it names and the one of the running instance. A warning, which points at the instance's `handles.key`, follows only when they come within an hour from three or more established registrable domains ([Established domains](push-gateway-limits.md#established-domains)), and are at least 10 and a tenth of all the handles established post offices sent in that time. A new instance, which knows fewer than three established domains, warns instead when at least 90% of at least 100 handles within an hour, from three or more registrable domains, name another master secret, or when none of the first 100 handles since the start names its own.

When Apple or Google keep failing for every device of an app (network, server errors, refused credentials), the gateway stops calling that service for 30 seconds, doubling up to 15 minutes, and answers `later` meanwhile.
