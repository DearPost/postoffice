# Configuration

Every flag and command of `postoffice`, grouped by topic. The push gateway is a separate program with flags of its own ([Push gateway flags](push-gateway.md#flags)).

- [Environment variables](#environment-variables)
- [Commands](#commands)
- [General](#general)
- [Envelope cache and memory](#envelope-cache-and-memory)
- [Network limits](#network-limits)
- [Registration and names](#registration-and-names)
- [App checks](#app-checks)
- [Key transparency](#key-transparency)
- [Post office directory](#post-office-directory)
- [Hosted domains and DNS](#hosted-domains-and-dns)
- [Push signals](#push-signals)
- [Old email](#old-email)

## Environment variables

Every flag except `-restored`, `-peer` and `-print-header-checks` can also be set with an environment variable: `DEARPOST_` and the flag's name in upper case with `_` for `-`, for example `DEARPOST_DOMAINS`, `DEARPOST_TRUSTED_PROXY` or `DEARPOST_LMTP_LISTEN`.

## Commands

| Command | What it does |
|---|---|
| `postoffice backup` | Writes a backup of the database; it works while the office runs ([Backups](data.md#backups)). |
| `postoffice grant-name` | Lets one person register one address, once ([Granting an address](registration.md#granting-an-address)). |
| `postoffice new-domain-key` | Replaces the domain key ([Replacing the domain key](federation.md#replacing-the-domain-key)). |
| `postoffice accept-key` | Shows both keys of another post office that changed its key, or takes the new one at once ([New keys of other post offices](federation.md#new-keys-of-other-post-offices)). |
| `postoffice -print-header-checks` | Prints Postfix `header_checks` that refuse mass mail, and exits ([Old email](#old-email)). |

## General

| Flag | Meaning |
|---|---|
| `-domains` | Served domains, comma-separated. The first one is primary. |
| `-api` | Public base URL of this office. Apps sign every request for its host, so it must be the one they reach the office at, whatever a proxy makes of the `Host` header. |
| `-api-others` | Further base URLs the API answers at, comma-separated, such as those it had before ([Changing the name of the API](deploy.md#changing-the-name-of-the-api)). |
| `-require-signed-host` | Refuse requests that do not name the post office they are made for. Off by default while test versions of the apps make such requests ([Requests without a host](operations.md#requests-without-a-host)). |
| `-listen` | HTTP address (default `:8080`). Behind a reverse proxy on the same host, listen on loopback, for example `127.0.0.1:8080`. |
| `-acme` | Serve HTTPS on :443 with Let's Encrypt instead, for `-domains` and the hosts of `-api` and `-api-others`. |
| `-trusted-proxy` | The address of the reverse proxy in front of the office, for example `127.0.0.1` (several proxies: their addresses, comma-separated; ranges are refused). Only on connections from it does the office believe `X-Forwarded-For`, and it takes the client's address from the last entry, the one the proxy appended. See [Behind a reverse proxy](deploy.md#behind-a-reverse-proxy). |
| `-proxy-listen` | `unix:/path` of a socket for the reverse proxy on the same host, besides `-listen`. Whoever can open it, the office's user and its group, is trusted as `-trusted-proxy` is. If it cannot be opened, the office logs an error and serves on `-listen` only. See [A socket for the proxy](deploy.md#a-socket-for-the-proxy). |
| `-data` | Data directory: keys, database and cache. See [Data, backups, upgrades and restores](data.md) for what to back up. |
| `-metrics-listen` | Private address for `/metrics`, `/healthz` and `/readyz`: `host:port`, for example `127.0.0.1:9090`, or `unix:/path` for a socket that only the office's user and its group can open. If it cannot be opened, the office logs an error and runs without it. |
| `-drain-timeout` | How long a shutdown waits for requests in flight (default `25s`). |
| `-peer domain=url` | Reach another office at a fixed URL (tests, private networks). Without it the office connects to other offices and witnesses only at public addresses. Through a proxy that the environment names (`HTTPS_PROXY`), the proxy decides where it connects. |
| `-restored` | Start with this once after any restore of `postoffice.db`; see [Restoring](data.md#restoring). |

## Envelope cache and memory

| Flag | Meaning |
|---|---|
| `-cache` | Size of the envelope cache (default `5GiB`, at least `64MiB`). Reserved on disk at start; the office never stores more. It can be raised or lowered between restarts. See [Sizing the cache](envelopes.md#sizing-the-cache). |
| `-cache-path` | Where the cache file lives, if not in the data directory. |
| `-sender-share` | Most of the cache one sender address may send in any 7 days (default `0.05`). |
| `-domain-share` | Most of the cache one other post office (its registrable domain) may send in any 7 days (default `0.25`). |
| `-remote-share` | Most of the cache all other post offices together may hold (default `0.75`); local senders keep the rest. |
| `-memory` | Most memory for request and answer bodies at once (default `256MiB`, at least `48MiB`). See [Memory](limits.md#memory). |

## Network limits

| Flag | Meaning |
|---|---|
| `-network-requests` | Most requests in flight from one IPv4 address or IPv6 /64, four times that from a /24 or /48, of those that cannot be authenticated before their body is read; streams are not counted (default `256`). Authenticated requests count against their device and address, or against the other post office that sent them (four times this value per registrable domain). |
| `-network-registrations` | Most registrations per hour from one IPv4 address or IPv6 /64, a third of them at once, four times that from a /24 or /48 (default `30`). Raise it only for tests, or for a private office whose people share one address. |
| `-network-conns` | Most open connections from one IPv4 address or IPv6 /64 (default `1024`). Connections from `-trusted-proxy` and on `-proxy-listen` are not limited; their clients are counted by `-network-requests`. |

## Registration and names

| Flag | Meaning |
|---|---|
| `-registration` | `attested` (default), `closed` or `open`, see [Registration modes](registration.md#registration-modes). Attested registration needs the [app checks](#app-checks). A closed office with the app credentials still serves rebinds. The descriptor states the mode, so apps ask for a sign-in only where it is needed. |
| `-max-addresses-per-account` | Addresses one Apple or Google account may have in use (default 3). The place of a deleted one comes back after 7 days, then 30, then a year, see [Limits](limits.md#what-a-person-has-and-when-more-comes-back). |
| `-address-changes` | Changes of address per Apple or Google account at once (default 3; -1 for no limit). As many more come 7 days after the last, then 30 days, then a year, see [Limits](limits.md#what-a-person-has-and-when-more-comes-back). A person keeps the mailbox, devices, letters and contacts, and the address they leave stays theirs and leads to the new one unless they hide it; every change to a new name uses one up, since names are never issued twice. Taking back an address left before and moving to another post office are not counted. See [Changing an address](addresses.md#changing-an-address). |
| `-own-domain-changes` | Changes of address to a new name on a domain the person hosts here, counted apart from `-address-changes` and in the same way (default 10; -1 for no limit, only together with `-address-changes -1`). Such a change uses up only a name of the person's own domain. See [Changing an address](addresses.md#changing-an-address). |
| `-deletion-days` | Days an address stays in use after its owner asked to delete it (default and least 7, at most 365). See [Deleting an address](addresses.md#deleting-an-address). |
| `-device-limit`, `-device-window` | Registrations per device within the window (0 to 3, default 0 for no limit; default window `720h`, 30 days). The window starts on the first of the month of the last registration, all that Apple and Google tell, and lasts at least to the end of that month. On iPhone and Mac it needs DeviceCheck. |
| `-project-names` | Names of your own service, comma-separated, each of 5 to 32 letters, for example the name in your domain. On the office's own domains nobody can register them, a name that contains them, or one made to look like them (`dear-p0st`, `anna.dearpost` and `dearpots` for `dearpost`, which is always reserved). Leave out words that are part of ordinary names. |
| `-reserved-file` | Extra reserved names and people's names on the office's own domains, see [Reserved names](reserved-names.md). |
| `-service-address` | DearPost address of the operator that answers for the service addresses of the office's own domains: `postmaster`, `abuse`, `hostmaster`, `webmaster`, `security`, `noc`, `privacy`, `support`, `help`, `info` and `contact`. Apps seal letters written to them to that address, so they are as private as any other letter, and tell the operator which one was written to (PROTOCOL.md, section 5.4). The descriptor carries it, so everyone can see it. It may be at another office. Empty: apps treat these addresses as ordinary email. Old email to them is separate, see `-oldmail-postmaster`. |
| `-role-mail-from` | Domains of your other post offices, comma-separated, whose role mail this office takes for `-service-address`, which must then be one of its own addresses. Those offices name the same address as their `-service-address` and `-oldmail-postmaster`, and forward their role mail to it sealed (PROTOCOL.md, section 12.10). Any other office, and role mail for any other address, gets `403` before the office looks at the address. |

## App checks

Attested registration needs the ids of the app it lets in ([Registration modes](registration.md#registration-modes)).

| Flag | Meaning |
|---|---|
| `-apple-team-id`, `-apple-bundle-id` | The iPhone app, for App Attest and Sign in with Apple. |
| `-apple-mac-signing-id` | Signing identifier of the Mac app, which must differ from the bundle id. App Attest on a Mac uses it, and its attestations must carry the key policy of a Mac with System Integrity Protection and full security. In App Store Connect, turn off "iPhone and iPad Apps on Apple Silicon Macs" for the iPhone app, so Mac users install the Mac app. |
| `-app-attest-allow-unknown-key-policies` | Switch off the Mac check of the iPhone app (see [App Attest key policies](registration.md#app-attest-key-policies)). Off by default. |
| `-apple-sign-in-audiences` | Client ids accepted in Sign in with Apple tokens (default: the bundle id and the Mac signing id). |
| `-app-attest-env` | `production` (default) or `development`. |
| `-app-attest-categories`, `-app-attest-min-version` | Accepted App Attest validation categories (default: App Store and TestFlight) and the oldest accepted app version. |
| `-devicecheck-key`, `-devicecheck-key-id` | DeviceCheck key (.p8) for the device limit on iPhone and Mac. |
| `-google-client-ids` | Client ids accepted in Sign in with Google tokens. |
| `-play-package`, `-play-cert-digests`, `-play-service-account` | The Android app, the SHA-256 digests of its signing certificates and a service account key allowed to decode Play Integrity tokens. |
| `-play-require-licensed` | Refuse Android installs that did not come from Google Play. |

## Key transparency

See [Key transparency](key-transparency.md).

| Flag | Meaning |
|---|---|
| `-kt-witnesses` | Primary domains of the witnesses asked to cosign this office's key transparency heads, comma-separated, at most 16. A witness answers 403 to a cosign request that names it by another of its domains. |
| `-kt-witness-for` | Logs (primary domains of other offices) this office audits and cosigns as a witness, comma-separated. |
| `-kt-new-per-epoch` | Most new addresses one hourly epoch of the key transparency log admits: at most, and by default, 8192, about 196,000 a day, which is the ceiling of one office. Registrations beyond it go to the next epochs with room, up to 6 hours ahead, and are then refused with `Retry-After` until there is room. Lower it to slow down mass registrations. |
| `-kt-new-generation` | Start this generation of the key transparency log; see [Starting a new generation](key-transparency.md#starting-a-new-generation). For one start only: the office refuses to start while it is still set and the log is already in that generation. |

## Post office directory

Only for a post office that confirms the directory of post offices, or wants to answer with it ([Confirming the post office directory](deploy.md#confirming-the-post-office-directory)).

| Flag | Meaning |
|---|---|
| `-directory-keys` | File with the public keys that sign the directory: `directory/keys.txt` of the protocol repository. Without it the office holds no directory, and `/v0/directory` answers 404. |
| `-directory` | The signed directory. The office looks once a minute whether the file changed. It keeps the newest directory it accepted, so an older file changes nothing. |

A mistake in either is logged as an error and never stops the office.

## Hosted domains and DNS

See [Hosted domains](hosted-domains.md).

| Flag | Meaning |
|---|---|
| `-max-hosted-domains`, `-max-hosted-addresses` | Domains one address may host (default 3) and addresses per hosted domain (default 1000). |
| `-dns-resolver` | The counting resolver, set up as in [Setting up BIND](hosted-domains.md#setting-up-bind): `host[:port]` (UDP, TCP when truncated) or `tls://host[:port]` (DNS over TLS). It must recurse from the root itself ([The counting resolver](hosted-domains.md#the-counting-resolver)). Its AD bit and its TTLs are believed, so a plaintext resolver must be on this host (a loopback address or `localhost`), and `tls://` may only lead to a resolver you run, never a public one. Inside Docker, `127.0.0.11` is Docker's embedded DNS, which forwards in plaintext to the host's resolvers: the office refuses it unless `-dns-resolver-insecure` is set. Without it, hosted domains are activated, but never suspended or passed to another owner. A domain suspended while the office still had one comes back on the lookup resolver's answers. |
| `-dns-resolver-insecure` | Allow a `-dns-resolver` reached in plaintext over the network. Anyone on that path can then make a hosted domain be suspended or pass to another owner; the office warns at start. |
| `-dns-resolver-broken-name` | A name whose DNSSEC signatures are deliberately broken, for the probe of the counting resolver (default `dnssec-failed.org`). If it ever stops being broken, no check counts until another such name is set. |
| `-dns-lookup-resolver` | The lookup resolver: `host[:port]` or `tls://host[:port]`, and it may be reached in plaintext. By default the system resolver. It must not be the same server as `-dns-resolver` (compared after normalising the host and the port); the office also warns at start if `/etc/resolv.conf` names the counting resolver. |

## Push signals

| Flag | Meaning |
|---|---|
| `-push-gateways` | Origins of the push gateways this office signals through, comma-separated. Devices register only with these. Default: `https://push.dearpost.app`, the gateway of the DearPost apps, unless `-api` is on `http`, as in a local test. `none`: no push signals. |

Only the gateway of the DearPost apps can wake them. With `none`, an app learns of a letter only when it runs: on an iPhone mostly when its owner opens it. The [post office directory](https://github.com/DearPost/protocol/blob/main/directory/README.md#what-a-post-office-needs) lists only post offices that name a gateway.

Every post office can wake the apps of its people through that gateway. The two [notices](push-gateway.md#notices) a person sees on a closed app, that letters have waited for a day and that there is a security warning, are shown only for a post office the directory lists, also on the domains it hosts for their owners.

What the gateway learns of your post office and its people is on [Push signals](push-gateway.md#what-the-gateway-learns): that a device of your domain is to be woken and when, never an address, a sender or a letter.

## Old email

See [Old email](old-email.md).

| Flag | Meaning |
|---|---|
| `-lmtp-listen` | LMTP for a front mail server, `host:port` or `unix:/path`. |
| `-policy-listen` | Postfix policy delegation server, `host:port` or `unix:/path`. |
| `-socketmap-listen` | Postfix socketmap server, `host:port` or `unix:/path`. |
| `-milter-listen` | Postfix milter that refuses at the end of data, before Postfix queues the message, `host:port` or `unix:/path`. |
| `-lmtp-nexthop` | Postfix transport the socketmap's `transport` map gives for DearPost addresses, e.g. `lmtp:inet:127.0.0.1:2424`. Behind a Postfix with mailboxes of its own, use a static transport map instead ([Postfix in front of the office](old-email.md#postfix-in-front-of-the-office)). |
| `-trusted` | Networks allowed on the four services above (default loopback; empty: unix sockets only). Unix sockets are created with mode 0660. |
| `-policy-max-conns`, `-socketmap-max-conns`, `-milter-max-conns` | Connections at the same time (default 256; Postfix keeps one per smtpd process, up to 100 by default). |
| `-smtp-listen` | Built-in SMTP receiver, when the office itself is the MX. Needs `-oldmail-postmaster`. |
| `-smtp-hostname` | Host name in the greeting and `Received` fields (default: the primary domain). |
| `-smtp-tls-cert`, `-smtp-tls-key` | PEM files for STARTTLS; renewed files are picked up without a restart. |
| `-oldmail-domains` | Domains whose MX leads here (default: all served domains when `-smtp-listen` or `-lmtp-listen` is set, otherwise none; `none` turns old email off). Leave out mixed domains whose MX points to another provider. |
| `-oldmail-own-senders` | Domains that also send ordinary email from mailboxes of the front mail server. Other served domains send none, so mail that names one of them as its sender, in the envelope or in the `From` field, is refused as forged. |
| `-oldmail-front-mailboxes` | Addresses whose ordinary mailbox stays on the front mail server although they are DearPost addresses too, comma-separated. Letters sealed in DearPost come to the app, ordinary email goes to the mailbox as before: the policy server and the socketmap leave it to the front server, and the app shows no Old Email for the address. |
| `-oldmail-postmaster` | DearPost address that receives mail for `postmaster@`, `abuse@` and the other role addresses. An address at another office must be the `-service-address`: the office then seals each message itself, signed with its domain key and naming the role address it was sent to, and delivers it to that address over federation, where it arrives in Old Email; nothing of it is kept here (PROTOCOL.md, section 12.10). The other office takes it only if its `-role-mail-from` names this office's domain and while that address has old email on there; until it does, senders get a temporary error and try again, and the log says why. |
| `-oldmail-max-size` | Largest old email (default `25MiB`). |
| `-oldmail-memory` | Memory for messages being received and sealed, all connections together (default `256MiB`). It must hold at least five times `-oldmail-max-size`: one message being received and the same message being sealed. Sealing gets half, and never less than it needs for one message; receiving gets the rest. |
| `-bulk-rules` | File with extra signs of mass mail: `header <field>`, `header <field> <value prefix>`, `domain <domain>`. |
| `-invite-base` | Prefix of invitation links in refusals (default `https://dearpost.app/invite`). The office adds `?lang=` with the owner's language, so the page there shows the invitation in it. |
| `-oldmail-authserv-id` | Authserv-id of the `Authentication-Results` field the front mail server adds, usually its host name. With it, old email the front server could not hand over for 3 days is bounced to a sender that field shows genuine (SPF passed for the domain of the envelope sender); without it such mail is never bounced. The recipient gets a notice either way. |
| `-print-header-checks` | Print Postfix `header_checks` that refuse mass mail, and exit. |
