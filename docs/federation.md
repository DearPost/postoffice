# Federation and domain keys

How post offices find each other and trust each other's domain keys, how to replace your own domain key, and what the office does when another post office changes its key.

- [Finding and trusting a post office](#finding-and-trusting-a-post-office)
- [Descriptors of other post offices](#descriptors-of-other-post-offices)
- [Replacing the domain key](#replacing-the-domain-key)
- [A lost domain key](#a-lost-domain-key)
- [New keys of other post offices](#new-keys-of-other-post-offices)

## Finding and trusting a post office

Post offices exchange letters over HTTPS ([protocol](https://github.com/DearPost/protocol)). They find each other by the `_dearpost._tcp` SRV record or `/.well-known/dearpost` ([Pointing a domain at the office](deploy.md#pointing-a-domain-at-the-office)). Requests between them are signed with the domain key (Ed25519 + ML-DSA-65), and domain keys are trusted on first use.

## Descriptors of other post offices

The descriptor held of any office keeps serving while fetches of it fail, for at most 24 hours after it was last fetched. It is dropped at once only when the domain says, through the DNS, that it has no post office: its SRV record has the target `.`, or it has no SRV record and its name does not resolve or answers 404 or 410 at `.well-known`.

A failed SRV lookup (SERVFAIL, a refusal, a timeout) is not such an answer: the office takes the domain's office as down, does not ask the domain's own host in its place, and keeps the descriptor held. So do a page that is not a descriptor and any failure at the target of an SRV record. A new descriptor that verifies replaces the one held.

So a domain key that leaked stops working here at most a day after its operator takes the office down, and at the next fetch (within an hour) after the operator replaces the key, or removes the SRV record and answers 404.

## Replacing the domain key

Other post offices and apps remember your domain key (`domain.key`) from their first contact. To replace it, for example because it may have leaked:

```bash
./postoffice new-domain-key -data ./data   # then restart the office, and back up domain.key and domain.key.change
```

The old key signs the change, the descriptor carries the signature (`domain.key.change`), and everyone takes the new key at once, the log of key transparency and hosted domains included. Keep the file for at least a year. Who misses two changes in a row waits as after a lost key.

## A lost domain key

If `domain.key` is lost and not in the backup, the office does not start. `postoffice new-domain-key -lost` makes a key that nothing vouches for:

- other post offices and apps take it after your domain has shown it for 72 hours, and letters in both directions wait until then;
- the log of key transparency starts a new generation, and apps ask people once to confirm the addresses of contacts they know for less than a week;
- the owners of hosted domains publish the new TXT record the app shows them.

## New keys of other post offices

In the same way your office waits 72 hours for a new key of another post office that its old key did not sign. It looks at that domain about every 6 hours by itself, logs the change, and you need not do anything.

To see both keys, or to take the new one at once after you checked its fingerprint with the other operator over another channel (the office may be running):

```bash
./postoffice accept-key other.example -data ./data
./postoffice accept-key other.example FINGERPRINT -data ./data
```
