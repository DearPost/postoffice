# Registration

Who can get an address on the post office, and how: the registration modes, the operator's grants of an address, and the checks of attested registration. Which names nobody can register is on [Reserved names](reserved-names.md).

- [Registration modes](#registration-modes)
- [Granting an address](#granting-an-address)
  - [What a grant lets through](#what-a-grant-lets-through)
  - [How the command works](#how-the-command-works)
- [Attested registration](#attested-registration)
  - [Accounts and devices](#accounts-and-devices)
  - [Refused names](#refused-names)
  - [Coming back to an address left here](#coming-back-to-an-address-left-here)
  - [Late and repeated requests](#late-and-repeated-requests)
- [App Attest key policies](#app-attest-key-policies)

## Registration modes

Who can get an address on your post office is the first thing to decide. `attested` registration, the default, lets people in from an app that the office can check, on a real device, signed in with Apple or Google, and needs the ids of that app. Without an app of your own, run the office `closed` and give each person a one-time grant of their address ([Granting an address](#granting-an-address)).

`-registration` sets who can get an address:

| Mode | Who registers | What you need |
|---|---|---|
| `attested` (default) | Anyone with the app on a real device, signed in with Apple or Google, at most 3 addresses in use per account ([Limits](limits.md#what-a-person-has-and-when-more-comes-back)). The mode for a public post office. | The ids of the app ([App checks](configuration.md#app-checks)), see below. |
| `closed` | Only a person you let in with a grant of their address ([Granting an address](#granting-an-address)), without a sign-in or an app check: you vouch for them. People who have an address keep it and all it does. | Nothing. |
| `open` | Anyone who reaches the office, without an app check or an account. | Only for tests, and for a short time to register addresses yourself. |

For iPhone and Mac the ids of the app are `-apple-team-id` and `-apple-bundle-id`, which are no secrets: the office checks App Attest and Sign in with Apple with Apple's public keys, so it can let in an app somebody else publishes, if that app offers your post office. For Android, only the developer of the app can read the answers of Play Integrity, so the office needs their service account and works only with an app of your own.

An address registered with a grant, or while registration was open, has no account behind it. If its owner loses every device and the recovery code, nothing can bring it back: rebinding needs the Apple or Google account it was registered with ([Rebinding an address](addresses.md#rebinding-an-address)).

## Granting an address

Without an app check of your own, give out the addresses of your family or friends from a closed office, one person at a time, when they are ready to register with the app at hand:

```bash
postoffice grant-name anna@example.org -for 30m
```

The same command lets a person listed in the [reserved names file](reserved-names.md) register their own name. The operator can also grant a service name they need themselves, for example `postoffice` for the address that answers service addresses (`-service-address`).

The command prints until when the grant lasts, a one-time code, and a registration link that carries the address and the code, for example:

```
Code: 3q2-7wAAAAAAAAAAAAAAAA
Link: https://dearpost.app/register#name=marta.kolar%40example.org&grant=3q2-7wAAAAAAAAAAAAAAAA
```

Give the link to the person, privately. It opens the DearPost app (`-register-base` or `DEARPOST_REGISTER_BASE` names the link of another app), which registers the address with the code in the request's `grant` (PROTOCOL.md, section 9.1). The address and the code are in the link's fragment, after `#`, which a browser never sends to a web server, so they appear in no server's log.

### What a grant lets through

Only a registration of exactly that address that carries the code passes the reserved file, once, within the time given: 10 minutes unless `-for` says otherwise, at most 7 days. Keep the window short: a grant made only when it is about to be used leaves nothing waiting. Anyone else who asks for the name meanwhile is refused it as before.

A closed office takes a registration only with such a code, once, before it expires, and needs no account and no app check for it: you vouch for the person. Without a code, or with a used, expired or wrong one, the office answers `403 forbidden` as to everyone, whatever the address, and before it checks any signature.

With `-beyond-limits` the registration also passes the limits of the account and the device, and uses neither: for a person whose case the limits did not foresee, who wrote to you. The sign-in and the app check stay, and the address never holds a place.

An address that was issued before is not granted again, with one exception: the address of a person who left it for another post office and has none here now. The grant lets that person come back to it at a closed office, or beyond the limits. Nobody else can use it, as the registration must be signed by the identity key the address was left with.

```bash
postoffice grant-name -beyond-limits anna@example.org -for 24h
```

Everything else still applies: the public name rules, the reserved file and issued names (except for the name granted), and, without `-beyond-limits`, the account, device and refusal limits. The one exception to the public name rules is a service name the operator grants themselves, as above. Names of mail operations and service addresses, test and example names, the project's names and slurs are never granted. Addresses on domains hosted for their owners are given out by their owners, not by grants.

### How the command works

- Running the command again for the same address makes a new code and voids the one before.
- A name without `@domain` is on the first of `-domains`.
- The command writes the grant to the office's database in `-data` (`DEARPOST_DATA`) and needs the office's `registration.key` there; the office may be running.
- In Docker, run it in the office's container: `docker exec CONTAINER /postoffice grant-name ...`.
- The registration uses the grant up, and an unused grant expires.
- The office keeps only keyed hashes of the address and of the code, and its log says only that a grant was used, never the name or the code.

## Attested registration

Only the app the office is set up for can register, on a real device (App Attest on iPhone and Mac, Play Integrity on Android), signed in with Apple or Google.

### Accounts and devices

The office keeps only a keyed hash of the account and counts the addresses it has in use (3 by default) and the places of deleted ones that have not come back yet. [Limits](limits.md#what-a-person-has-and-when-more-comes-back) says when they do. The account limit is exact. Addresses on a domain the account hosts here have a limit of their own, 10, and do not count for the device.

A refusal carries the time from which the same request passes, `until`. `account-limit` without it means that addresses in use hold every place: the person deletes one, or registers at another post office.

An optional per-device limit uses DeviceCheck and Play device recall bits and learns nothing about the person. A device is counted only once its address is created. Its registrations count for a month (`-device-window`): Apple and Google tell only the month of the last one, which is read as its first day, so a device waits until about the end of that month, 31 days at most.

- Device recall is open only to eligible apps and is not evaluated for every device. Android devices without it are limited by the account limit, device integrity and recent device activity, and counted only in aggregate (`Office.RegistrationStats`, logged hourly).
- The DeviceCheck token is bound into the App Attest client data, so a token from another device cannot be swapped in.

The device limit is a bound, not an exact count. At most 2 registrations per network (an IPv4 address or an IPv6 /64) are in flight at once: a request counts only once its body has arrived, within 30 seconds plus its length at 4 KB/s, at most 10 minutes. On iPhone and Mac the bits are read again just before the new count is written. Registrations that still race read the same count, so one device gets at most the limit times its registrations in flight at once (with a limit of 3: 6 addresses from one network, 12 from two at once), each 3 of them on their own Apple or Google account.

### Refused names

Until a request is signed in and attested, the only name it can be refused is one a public rule reserves (`409 name-reserved`). A request for an issued name, a look-alike of one, a name listed in the reserved file and a free name get the same answers. After that, the first three get one answer, `409 name-taken`, with the same status, body and headers after the same work.

An account refused 20 names within a day gets `429 rate-limited` for every name until the day is over, so it cannot sweep a list of names.

### Coming back to an address left here

A person who moved to another post office may take back an address they left here with a registration of exactly that address, under the identity key it was left with (PROTOCOL.md, section 6.8). It needs the sign-in and the app check like any other, takes a place of the account and counts for the device, but asks nothing about the name: only that key could sign it. The versions of the address and its history in the key transparency log go on. The settings start anew.

While the office still keeps the devices of an address left, for 7 days, it registers no other address for them: `409 conflict`. The person takes the one they left back, and changes it here if they want another.

### Late and repeated requests

A register request is refused (`403 request-expired`, with the office's time in the body) if its device's `active_from` is more than 15 minutes old, the 10 minutes a challenge lives plus the clock skew. This holds in every registration mode, and is checked again just before the address is stored. A request held up on the way never creates an address after the app has given up on it and dropped its keys, which would take the name forever and use up one of the account's places.

Apps take `active_from` from the office's clock (the challenge, or the `Date` header, which the office sets from its own clock), so a device clock that is off does not matter.

The same bytes sent again get `201` however late. A request built again after the app lost them, whose record says what the stored one says under the same identity key, gets `201` with the stored record and changes nothing, except on a closed office.

## App Attest key policies

App Attest keys are judged by what Apple signs into the attestation, not by the app identifier the client names. The key policy of a Mac with System Integrity Protection and full security passes under both identifiers.

Under the iPhone app's identifier the office also accepts the key policy of iPhone keys (as in Apple's sample attestation) or none (older systems). It refuses any other policy and any key whose attestation names macOS without the Mac policy, so a Mac without System Integrity Protection cannot register as the iPhone or iPad app (an iPad app on a Mac, a Catalyst build, a decrypted copy).

If you publish an app of your own, check real attestations of iPhone, iPad, the iPad app on a Mac, the Mac app and a Catalyst build against this rule, and of Macs on older macOS versions with System Integrity Protection turned off: if such a Mac attests with neither a key policy nor an OS name, it passes as an older iPhone.

The office counts the policies it does not recognise (`unknown_key_policies` in the hourly `registration` log line, `Office.RegistrationStats`) and, separately, keys with neither a policy nor an OS name (`bare_app_attest_keys`). If real devices show up among the unknown ones, `-app-attest-allow-unknown-key-policies` switches the extra rule off while it is fixed.
