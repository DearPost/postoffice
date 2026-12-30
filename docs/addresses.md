# Changing, deleting and recovering addresses

What happens to an address after it is registered: a change to another address, a deletion, a rebind after its owner lost every device, a return with the recovery code, and new devices that wait before they act for the address.

- [Changing an address](#changing-an-address)
- [Deleting an address](#deleting-an-address)
- [Rebinding an address](#rebinding-an-address)
- [Coming back with the recovery code](#coming-back-with-the-recovery-code)
- [Devices that are not active yet](#devices-that-are-not-active-yet)

## Changing an address

A person can take another address on any domain of the office, or at another office, and keep the mailbox: devices, prekeys, waiting letters, blocks, settings and everything counted for or against them (PROTOCOL.md, sections 6.8 and 6.9). How many changes one account gets at once is set by `-address-changes`, and those to a new name on a domain the person hosts here, counted apart, by `-own-domain-changes` ([Configuration](configuration.md#registration-and-names)); more come back by steps ([Limits](limits.md#what-a-person-has-and-when-more-comes-back)).

The office keeps all of that under the first address the person had here, so a change moves only what says where letters go. `internal/store/change.go` lists each table and `internal/office/person.go` each counter in memory.

The devices of an address that was closed because its domain passed to another owner may change it too. They look up its last record, which nobody else is told. The change counts for nothing, once for each address: if the domain comes back and passes on again, the next one counts. One of an address that held a place for the own domains of its account counts like any other ([Limits](limits.md#what-a-person-has-and-when-more-comes-back), [Hosted domains](hosted-domains.md#suspension-and-takeover)).

A person who moved to another office may take back an address they left here, with a registration ([Registration](registration.md#coming-back-to-an-address-left-here)).

The address left stays the person's for good and answers `410 address-moved` with a signed pointer, or, if they hide it, exactly as a closed address does. The log names no address.

## Deleting an address

A deletion waits `-deletion-days`. Every other device of the owner hears of it at once and can cancel it, so a few minutes with an unlocked phone destroy nothing.

After that it leaves only the hashes that keep the names from being issued again and, for a year at most, the times under the keyed hash of the account that say when its place and its changes come back ([Data](data.md#what-the-limits-keep)). The log names no address.

The answer to the request says when the place of the address comes back to the account (`place_at`): with the deletion for the first 3 of a year, later for more or for a reported address ([Limits](limits.md#what-a-person-has-and-when-more-comes-back)).

## Rebinding an address

Only the registration account can ask to rebind an address after its owner lost every device:

- The new identity waits 7 days.
- The old devices are alerted at once and can cancel. So can the old identity key alone, from the recovery code.
- Letters sealed to the old keys never reach the new one: `409 stale-record` makes the sender seal again.

Rebinds work with registration closed. An address registered with a grant, or while registration was open, has no account behind it, and rebinding needs the Apple or Google account an address was registered with ([Registration modes](registration.md#registration-modes)).

A rebind tells nothing about an address to anyone but its account. A missing address, one without an account and one with another account get the same `403`, and only after the sign-in matches does the office say more or check the app with Apple or Google. Rebinds are limited per network and per /24 and /48, on a budget of their own.

## Coming back with the recovery code

A person who lost every device but kept the identity key looks the address up with a request signed by that key (`DearPost-Identity`), then joins as a new device that waits 24 hours like any other. During a rebind the same key sees the rebind and cancels it, also while the address's hosted domain is suspended or belongs to another owner by now.

A request that does not verify, or names an address that does not exist, gets the answer of an unsigned request after the same work. Failures are limited per network and successes per address, in memory only.

## Devices that are not active yet

A device that is not active yet, added without a confirmation a moment ago, only prepares itself (prekeys, push, its inbox, its own record) until its `active_from` or a confirmation by another device. Every request that acts for the address, a letter first of all, gets `403 device-waiting` with its `active_from`, decided from the headers.

The office stamps every letter it stores with the time it took it (`accepted` in the inbox item), so that the recipient's app discards a letter whose certificate shows its device was not active yet.

Against a device that signs itself a certificate, or an office that lets a waiting device send, the protection is the owner's: the new device is shown on their other devices at once and in key transparency, and they revoke it (PROTOCOL.md, sections 6.5 and 7.3).
