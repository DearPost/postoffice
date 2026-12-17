# DearPost post office

A post office for [DearPost](https://dearpost.app): calm, end-to-end encrypted mail for the people you care about. Anyone can run a post office on their own domain; post offices exchange letters over HTTPS ([protocol](https://github.com/DearPost/protocol)).

A post office never sees the text of a letter. It keeps public keys and addresses, holds sealed envelopes until the recipient's devices pick them up (at most 7 days), and then deletes them. It keeps no sent mail, no read status, no delivery schedule and no IP logs.

## What it does

- Addresses on one or more domains, with signed address records and device certificates.
- One-time prekeys: each is handed out once and deleted, for forward secrecy.
- Envelopes: passed straight to a connected device without touching the disk, otherwise kept in a bounded cache. A full cache answers `503 Retry-After`; the sender's app holds the letter and retries.
- Returns: an envelope nobody picked up in 7 days is deleted, and the sender gets a notice with only the envelope id.
- Federation with other post offices: discovery by `_dearpost._tcp` SRV record or `/.well-known/dearpost`, requests signed with the domain key (Ed25519 + ML-DSA-65), trust on first use for domain keys.
- Blocks, rate limits that people never reach, reserved names, names never reused.

Not yet: key transparency (specified in PROTOCOL.md section 16), the push gateway client, registration with Sign in with Apple / Google and App Attest / Play Integrity, receiving ordinary email over LMTP.

## Run

```bash
go build ./cmd/postoffice
./postoffice -domains example.org -api https://post.example.org -data ./data -cache 5GiB
```

| Flag | Meaning |
|---|---|
| `-domains` | Served domains, comma-separated. The first one is primary. |
| `-api` | Public base URL of this office. |
| `-listen` | HTTP address behind a reverse proxy (default `:8080`). |
| `-acme` | Serve HTTPS on :443 with Let's Encrypt instead. |
| `-data` | Data directory: `domain.key` and `postoffice.db`. Back up `domain.key`; never back up the cache. |
| `-cache` | Size of the envelope cache. The office never stores more. |
| `-registration` | `closed` (default) or `open`. Open registration is for tests and private offices. |
| `-reserved-file` | Extra reserved names, one per line. |
| `-peer domain=url` | Reach another office at a fixed URL (tests, private networks). |

Every flag can also be set with an environment variable, for example `DEARPOST_DOMAINS`.

For a domain to point at this office, publish either `_dearpost._tcp.<domain>` SRV to the office host, or serve `/.well-known/dearpost` on the domain itself (the office answers it at `/.well-known/dearpost?domain=<domain>`).

Behind a reverse proxy, pass through `/.well-known/dearpost` and `/v0/`, and allow WebSocket upgrades on `/v0/stream`. Turn off access logs for the office.

## Docker

The image is built from the directory that holds both this repository and `protocol`:

```bash
docker build -f postoffice/Dockerfile -t dearpost/postoffice .
docker run -v dearpost:/var/lib/dearpost -p 8080:8080 dearpost/postoffice -domains example.org -api https://post.example.org
```

## Test

```bash
go test -race ./...
```

The tests run several post offices on loopback and send letters between them.

## License

GNU Affero General Public License v3.0, see [LICENSE](LICENSE).
