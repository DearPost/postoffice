# DearPost post office

A post office for [DearPost](https://dearpost.app): calm, end-to-end encrypted mail for the people you care about. Anyone can run a post office on their own domain; post offices exchange letters over HTTPS ([protocol](https://github.com/DearPost/protocol)).

A post office never sees the text of a letter. It keeps public keys and addresses, holds sealed envelopes until the recipient's devices pick them up (at most 7 days), and then deletes them. It keeps no sent mail, no read status, no delivery schedule and no IP logs.

This repository also has the push gateway, a separate program that wakes devices for any post office ([Push signals and the push gateway](docs/push-gateway.md)), and `dearpost-watch`, which tells the owner of a post office when something is wrong ([Watching post offices](docs/watch.md)).

## What it does

- Serves addresses on one or more domains, with signed address records and device certificates.
- Keeps one-time prekeys for forward secrecy: each is handed out once and deleted; a device that has run out is asked for more and reached through its last-resort prekey until it uploads them.
- Holds sealed envelopes in a cache of fixed size, with a share of it per sender and per other post office, and sends the sender a return notice for an envelope nobody picked up in 7 days.
- Exchanges letters with other post offices, with requests signed by the domain key.
- Puts every version of every address record into a public key transparency log, and can witness the logs of other post offices.
- Lets people register from the app on a real device, signed in with Apple or Google, or with a one-time grant from the operator.
- Hosts domains for their owners with a TXT and an SRV record.
- Can answer with the signed directory of post offices, and confirm every week that it is the newest ([Confirming the post office directory](docs/deploy.md#confirming-the-post-office-directory)).
- Wakes devices that are not connected with an empty push through a push gateway, and lets a person know when a letter waited a day or a security warning 25 minutes without an app that fetched it (the gateway of the DearPost apps shows this for the post offices of the directory).
- Accepts ordinary email for compatibility, over LMTP from a front mail server or over its own SMTP receiver, and seals it at once.

## Requirements

- Go 1.26.1 or later to build it (see `go.mod`), or Docker.
- Linux for production; macOS for development ([Durability and lost files](docs/data.md#durability-and-lost-files)).
- A domain, and HTTPS in front of the office: a reverse proxy such as nginx or Apache 2.4.47 or later, or `-acme` for Let's Encrypt on port 443.
- For domains hosted for their owners: BIND as the counting resolver ([Setting up BIND](docs/hosted-domains.md#setting-up-bind)).
- For old email: Postfix 3.0 or later in front of the office, or the office as the MX ([Old email](docs/old-email.md)).
- For push signals: a push gateway. The default is the one of the DearPost apps, which only it can wake.

## Quick start

Until the protocol's Go module is published, `go.mod` takes it from a directory beside this one, so clone both repositories into the same directory:

```bash
git clone https://github.com/DearPost/protocol
git clone https://github.com/DearPost/postoffice
cd postoffice
go build ./cmd/postoffice
./postoffice -domains example.org -api https://post.example.org -data ./data -cache 5GiB \
  -listen 127.0.0.1:8080 -trusted-proxy 127.0.0.1 -registration closed
```

It makes its keys, its database and its cache file in `./data`, and serves the domain; with `-registration closed` only a person you give a grant to can register.

Next:

1. Point the domain at the office ([Pointing a domain at the office](docs/deploy.md#pointing-a-domain-at-the-office)).
2. Decide who can get an address on your post office ([Registration modes](docs/registration.md#registration-modes)).
3. Follow the remaining steps in [Running a post office](docs/deploy.md#steps).

## Documentation

| Page | What it covers |
|---|---|
| [Running a post office](docs/deploy.md) | The steps to a running office, DNS records, a reverse proxy, confirming the directory, Docker. |
| [Configuration](docs/configuration.md) | Every flag, environment variable and command of `postoffice`. |
| [Registration](docs/registration.md) | Registration modes, grants of an address, and the checks of attested registration. |
| [Reserved names](docs/reserved-names.md) | Names nobody can register, and the file for mailbox names and people's names. |
| [Changing, deleting and recovering addresses](docs/addresses.md) | Address changes, deletion, rebinding, the recovery code, devices that wait. |
| [Data, backups, upgrades and restores](docs/data.md) | The data directory, what to back up, migrations, going back, restoring. |
| [Operations](docs/operations.md) | Health checks, metrics, logs and shutdown. |
| [Watching post offices](docs/watch.md) | `dearpost-watch`, a program that writes to the owner when something stays wrong. |
| [Letters and the envelope cache](docs/envelopes.md) | Shares of the cache, the answer step, returns, and sizing the cache. |
| [Limits and abuse resistance](docs/limits.md) | Memory, requests in flight, and the limits that hold back abuse. |
| [Old email](docs/old-email.md) | Ordinary email over LMTP from Postfix or over the built-in SMTP receiver. |
| [Federation and domain keys](docs/federation.md) | How post offices find and trust each other, and how to replace a domain key. |
| [Hosted domains](docs/hosted-domains.md) | Domains hosted for their owners, suspension and takeover, and the DNS resolvers that check them. |
| [Key transparency](docs/key-transparency.md) | The public log of address records, witnesses, metrics and new generations of the log. |
| [Push signals and the push gateway](docs/push-gateway.md) | How the office wakes devices, and how to run a push gateway. |
| [Push gateway limits](docs/push-gateway-limits.md) | The gateway's limits per post office, its handling of post office keys, and its abuse model. |
| [Testing](docs/testing.md) | What the tests cover, and the tests that run only when asked. |

## Test

```bash
go test -timeout 40m ./...
go test -race -timeout 2h ./...
```

The office's tests take longer than `go test`'s default 10 minutes, and about four times as long under `-race`, hence the timeouts. [Testing](docs/testing.md) describes what the tests cover and how to run the tests that are skipped by default.

## Name

You may run this program, change it and offer it to others, and say that your post office is "compatible with DearPost". Do not name your product or your post office DearPost, or anything that could be mistaken for it ([how to name your work](https://dearpost.org/compatible/)). The license covers the code, not the name DearPost or its logo, as its section 7(e) allows.

## Contributing

Reports and pull requests are welcome: [Contributing](CONTRIBUTING.md) has the terms.

## License

GNU Affero General Public License v3.0, see [LICENSE](LICENSE).
