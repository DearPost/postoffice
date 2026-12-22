# Changing, deleting and recovering addresses

What happens to an address after it is registered: a change to another address, a deletion, a rebind after its owner lost every device, a return with the recovery code, and new devices that wait before they act for the address.

- [Changing an address](#changing-an-address)
- [Deleting an address](#deleting-an-address)
- [Rebinding an address](#rebinding-an-address)
- [Coming back with the recovery code](#coming-back-with-the-recovery-code)
- [Devices that are not active yet](#devices-that-are-not-active-yet)

## Changing an address

A person can take another address on any domain of the office, or at another office, and keep the mailbox: devices, prekeys, waiting letters, blocks, settings and everything counted for or against them (PROTOCOL.md, sections 6.8 and 6.9). How many changes one account gets is set by `-address-changes`, and those to a new name on a domain the person hosts here, counted apart, by `-own-domain-changes` ([Configuration](configuration.md#registration-and-names)).

The office keeps all of that under the first address the person had here, so a change moves only what says where letters go. `internal/store/change.go` lists each table and `internal/office/person.go` each counter in memory.

The address left stays the person's for good and answers `410 address-moved` with a signed pointer, or, if they hide it, exactly as a closed address does. The log names no address.

## Deleting an address

A deletion waits `-deletion-days`. Every other device of the owner hears of it at once and can cancel it, so a few minutes with an unlocked phone destroy nothing.

After that it leaves only the hashes that keep the names from being issued again and the numbers of addresses and changes per account. The log names no address.

## Rebinding an address

Only the registration account can ask to rebind an address after its owner lost every device:

- The new identity waits 7 days.
- The old devices are alerted at once and can cancel. So can the old identity key alone, from the recovery code.
- Letters sealed to the old keys never reach the new one: `409 stale-record` makes the sender seal again.

Rebinds work with registration closed. An address registered with a grant, or while registration was open, has no account behind it, and rebinding needs the Apple or Google account an address was registered with ([Registration modes](registration.md#registration-modes)).

A rebind tells nothing about an address to anyone but its account. A missing address, one without an account and one with another account get the same `403`, and only after the sign-in matches does the office say more or check the app with Apple or Google. Rebinds are limited per network and per /24 and /48, on a budget of their own.

## Coming back with the recovery code

A person who lost every device but kept the identity key looks the address up with a request signed by that key (`DearPost-Identity`), then joins as a new device that waits 24 hours like any other. During a rebind the same key sees the rebind and cancels it.

A request that does not verify, or names an address that does not exist, gets the answer of an unsigned request after the same work. Failures are limited per network and successes per address, in memory only.

## Devices that are not active yet

A device that is not active yet, added without a confirmation a moment ago, only prepares itself (prekeys, push, its inbox, its own record) until its `active_from` or a confirmation by another device. Every request that acts for the address, a letter first of all, gets `403 device-waiting` with its `active_from`, decided from the headers.

The office stamps every letter it stores with the time it took it (`accepted` in the inbox item), so that the recipient's app discards a letter whose certificate shows its device was not active yet.

Against a device that signs itself a certificate, or an office that lets a waiting device send, the protection is the owner's: the new device is shown on their other devices at once and in key transparency, and they revoke it (PROTOCOL.md, sections 6.5 and 7.3).
