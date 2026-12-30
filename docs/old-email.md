# Old email

Ordinary email to a DearPost address (PROTOCOL.md section 12): how it reaches the office, how to set up a Postfix server in front of it, and what the office does with each message. The flags are in [Configuration](configuration.md#old-email).

- [What the office does with old email](#what-the-office-does-with-old-email)
- [Postfix in front of the office](#postfix-in-front-of-the-office)
  - [The server's own mailboxes](#the-servers-own-mailboxes)
  - [The policy check](#the-policy-check)
  - [Mass mail rules and message size](#mass-mail-rules-and-message-size)
  - [A server that also keeps other mail](#a-server-that-also-keeps-other-mail)
  - [A content filter behind Postfix](#a-content-filter-behind-postfix)
  - [Checking the setup](#checking-the-setup)
- [How the office decides over LMTP](#how-the-office-decides-over-lmtp)
  - [Mail held for 3 days](#mail-held-for-3-days)
- [SPF and DMARC](#spf-and-dmarc)

## What the office does with old email

Ordinary email to a DearPost address is accepted only for compatibility, sealed at once to the recipient's devices and never stored in plain text. Unpicked old email is deleted after 3 days. The office never sends ordinary email.

Mass mail is refused by technical signs. When an owner turns old email off, senders get refusals that invite them to DearPost: one English line, as SMTP replies are ASCII, with a link to a page that shows the invitation in the language the owner chose (`-invite-base`).

Old email reaches the office in one of two ways:

- over LMTP from a front mail server ([Postfix in front of the office](#postfix-in-front-of-the-office));
- over the built-in SMTP receiver, when the office itself is the MX (`-smtp-listen`, which needs `-oldmail-postmaster`).

In Docker, the mail services listen on high ports inside the container ([Docker](deploy.md#docker)).

## Postfix in front of the office

When a Postfix server already receives mail for the domain, it stays in front: it keeps its own mailboxes and passes mail for DearPost addresses to the office over LMTP. Its spam filter checks the mail first. The server's own mailboxes must never depend on the office: if the office is down, mail for them is delivered as usual, and only mail for DearPost addresses waits.

The office never stores old email in plain text, but Postfix writes every message to its queue on disk before delivering it. A message for a DearPost address it could not hand over stays there, in plain text, until the office takes it or it ends: up to 3 days while the office defers it, and up to `maximal_queue_lifetime` while the office is down. Watch that the office is up.

Run the office with, for example, `-lmtp-listen 127.0.0.1:2424 -policy-listen 127.0.0.1:2526 -socketmap-listen 127.0.0.1:2527 -milter-listen 127.0.0.1:2528`, and add to Postfix `main.cf`:

```
# Every domain with DearPost addresses is a virtual mailbox domain,
# domains with DearPost addresses only included.
virtual_mailbox_domains = <existing domains>, example.org
# DearPost addresses are mailboxes of the post office. The office is asked
# only about recipients the existing maps do not know; while it is down,
# such recipients get a temporary error.
virtual_mailbox_maps = <existing maps>, socketmap:inet:127.0.0.1:2527:recipient
# Mail for the DearPost domains goes to the office over LMTP, but for the
# server's own mailboxes there. A static map: the transport of a recipient
# never depends on the office being up.
transport_maps = <existing maps>, hash:/etc/postfix/dearpost_transport
# Ask the post office about every recipient while the sender is connected:
# unknown addresses, old email turned off, forged and automatic senders,
# the declared size and temporary limits are refused in the SMTP session,
# by the sender's own server, never by a bounce from this one. If the
# office does not answer within 3 seconds, the check is skipped at once.
# Put it before reject_unlisted_recipient, if that is among the existing
# restrictions (see "The policy check").
smtpd_recipient_restrictions = <existing restrictions>, check_policy_service { inet:127.0.0.1:2526, timeout=3s, try_limit=1, default_action=DUNNO }
# Admit the message at the end of data, with its real size, and reserve
# its room until Postfix hands it over. Keep any existing entries.
smtpd_end_of_data_restrictions = <existing restrictions>, check_policy_service { inet:127.0.0.1:2526, timeout=3s, try_limit=1, default_action=DUNNO }
# Refuse in the session, before the message is queued, what only the
# message itself shows (mass mail, a header too large, a header line longer
# than 998 characters, the real size), when every recipient is a DearPost
# address. After any existing milter,
# such as Rspamd; if the office is down or does not answer in time, mail
# goes on and is judged at LMTP time.
smtpd_milters = <existing milters>, { inet:127.0.0.1:2528, protocol=6, connect_timeout=5s, command_timeout=5s, content_timeout=15s, default_action=accept }
# Mail for DearPost addresses waits in the queue while the office is down.
# The office ends a message Postfix has held for 3 days (see below), so
# Postfix must keep it longer: never less than 3 days, 5 days is the
# default. A message still there when this time runs out, because the
# office was down longer, makes Postfix write a notice of non-delivery to
# its sender, who may be forged: raise the lifetime, or watch the office.
maximal_queue_lifetime = 5d
# With less than this many bytes free on the disk of the queue, senders'
# servers wait and keep their mail: for all mail of the server, so set it
# well below what the disk normally has free.
queue_minfree = 3221225472
# Queue ids that are not reused, by which the office knows a message it
# admitted at the end of data.
enable_long_queue_ids = yes
# Pass lines on over LMTP as they came, unfolded. The office refuses a
# message with a header line longer than 998 characters (RFC 5322); folded
# by Postfix, such a line could end the header section for the office
# before fields Postfix and its filters saw.
lmtp_line_length_limit = 0
```

`/etc/postfix/dearpost_transport` (run `postmap` on it after every change) names the DearPost domains, and the server's own mailboxes on them with the null entry `:`, which keeps their usual transport:

```
example.org          lmtp:inet:127.0.0.1:2424
owner@example.org    :
```

Do not put the socketmap into `transport_maps`, not even after the existing maps. Postfix looks up the full address of every recipient in each map before it tries the domain, and defers the message when a map cannot answer: while the office is down, mail for the server's own mailboxes, and for every other domain on the server, would wait too.

The settings in braces need Postfix 3.0 or later. An older Postfix has no default action for a policy service that does not answer: while the office is down it would defer mail for the server's own mailboxes too, so do not use it in front of an office.

When smtpd runs chrooted, a unix socket for the milter goes under the chroot: `-milter-listen unix:/var/spool/postfix/dearpost/milter` and `smtpd_milters = unix:/dearpost/milter`, with Postfix in the socket's group.

### The server's own mailboxes

Put the names of the front server's own mailboxes on these domains into `-reserved-file` ([Reserved names](reserved-names.md)): nobody can register them as DearPost addresses, and the office leaves mail for them to Postfix.

One address can be both: a mailbox of the front server and a DearPost address. List it in the server's own maps and with `:` in `dearpost_transport` like the other mailboxes, and name it in `-oldmail-front-mailboxes`.

With `-oldmail-postmaster` set, the socketmap also knows `postmaster@`, `abuse@` and the other role addresses on these domains, and the office passes their mail to that DearPost address. If the front server keeps role addresses on these domains as mailboxes of its own, list them in its existing maps and with `:` in `dearpost_transport`, like its other mailboxes; the existing maps answer first.

### The policy check

Place the policy check after `reject_unauth_destination` and before any `permit` that could match mail from the internet.

Place it before `reject_unlisted_recipient` too. Otherwise Postfix refuses recipients that do not exist by itself, and the office, which slows down whoever tries many of them, never learns of them. While the office is down, `reject_unlisted_recipient` still answers for it with a temporary error.

What is over a limit of the office ([Limits](limits.md#old-email)) is refused here with a temporary error, at the recipient or at the end of data, for role addresses such as `abuse@` too. The message stays with the sender's server, which tries again, and not in the queue of yours.

With these time limits an office that accepts connections but does not answer delays mail for the server's own mailboxes by about 8 seconds a session (the milter's and the policy check's time limits; measured with Postfix 3.7), not by minutes.

A session for a DearPost address then waits for Postfix's fixed socketmap time limit of 100 seconds and gets a temporary error; the sender's server retries. A message for a DearPost address and one of the server's own mailboxes together waits as long, about 105 seconds in all, before Postfix accepts it for its own mailbox.

### Mass mail rules and message size

If Postfix serves only DearPost domains, also add the output of `postoffice -print-header-checks` to its `header_checks`. On a server that also has ordinary mailboxes these rules would refuse mass mail for those mailboxes too, so leave them out.

Keep Postfix's `message_size_limit` at or below `-oldmail-max-size`.

### A server that also keeps other mail

With the settings above the policy server sees the envelope of every message on the server, and the milter sees its content. On a server that also keeps mailboxes the office has no business with, ask it about the DearPost domains only, and leave the milter out:

```
smtpd_restriction_classes = <existing classes>, dearpost
dearpost = check_policy_service { inet:127.0.0.1:2526, timeout=3s, try_limit=1, default_action=DUNNO }
# Before reject_unlisted_recipient, as above.
smtpd_recipient_restrictions = <existing restrictions>, check_recipient_access hash:/etc/postfix/dearpost_policy
smtpd_end_of_data_restrictions = <existing restrictions>, check_recipient_access hash:/etc/postfix/dearpost_policy
```

`/etc/postfix/dearpost_policy` names the DearPost domains, and with `DUNNO` the server's own mailboxes on them:

```
example.org          dearpost
owner@example.org    DUNNO
```

The office then learns nothing about other mail but the recipients none of the server's maps know, and other mail never waits for it. What the milter would have refused during the session, such as mass mail, is dropped at LMTP time instead, without a word to its sender. Postfix does not ask at the end of data about a message to several recipients, because a check by recipient has no recipient then. The office counts such a message when it comes over LMTP, for the client Postfix names in its own `Received` field, so the next recipient from that network waits if it is over its share. Over an hourly limit, such a message may wait in the queue.

If people with a mailbox on the server may write to DearPost addresses, place the check before `permit_sasl_authenticated`, so that they too are told when an address takes no old email.

### A content filter behind Postfix

Postfix may hand queued messages to a filter such as Amavis (`content_filter`) and queue them again when they come back. The office knows a message it admitted by the queue id Postfix gave it first. The filter must keep the `Received` fields and give messages back from a loopback address.

If you use the milter, keep it off the port on which the filter gives messages back (`no_milters` in its `receive_override_options`): a refusal there would make Postfix write a notice of non-delivery.

### Checking the setup

Check once, and after every change of the configuration, that the office is not in the way of the server's own mail:

1. Stop the office.
2. Send a test message (with `swaks` or any mail client) to one of the server's own mailboxes and one to a DearPost address. The first is delivered at once and `postqueue -p` does not list it; the second is refused with a temporary error during the session, or waits in the queue.
3. Start the office again. The waiting message is delivered within the next queue run (`postqueue -f` delivers it at once).

## How the office decides over LMTP

Over LMTP the office never refuses: Postfix has accepted the message already, and a refusal would make it send a notice of non-delivery, often to a forged sender. It takes every recipient and every sender Postfix accepted, decides at the end of data, and drops what it refuses for good, with the reason in its reply.

With the milter, a message for DearPost addresses only is refused during the session instead, by the sender's own server. A message for DearPost addresses and ordinary mailboxes together goes on: one reply cannot refuse it for some recipients only.

Mail for an address that was a DearPost address once and is gone is dropped like other refused mail, never bounced, whether or not its sender is authenticated.

A recipient that was never a DearPost address, such as one of the server's own mailboxes missing from `dearpost_transport`, gets `451 4.3.0` instead, however long Postfix has held the message. The mail stays in the queue (`postqueue -p` shows the reason) until the route is fixed, or until `maximal_queue_lifetime` ends, when Postfix returns it to its sender.

A recipient the policy check admitted at the end of data is not held to the hourly and network limits again; only a full cache can still defer it.

A message must have exactly one `From` field with exactly one address, which is what the recipient sees as its sender. The address may not be on a domain of the office that sends no ordinary email (all of them but `-oldmail-own-senders`). Role addresses take messages without this too, as they take mass mail.

### Mail held for 3 days

A message deferred for a temporary reason waits in the Postfix queue, but once Postfix has held it for 3 days (by the date of the `Received` field Postfix added) it ends:

- the recipient gets a short notice that an ordinary email could not be delivered, naming the sender's domain only when SPF authenticated it as below and an unknown sender otherwise;
- Postfix writes a notice to the sender only if `-oldmail-authserv-id` is set and Postfix's own `Authentication-Results` field shows SPF passing for the domain of the envelope sender.

DMARC or DKIM alone never makes it write a notice: they vouch for the `From` field, and a signed message can be sent again with any envelope sender.

Configure the front server to add exactly one such field (with Rspamd, the `authentication-results` routine of its `milter_headers` module), and to remove fields that claim its authserv-id from incoming mail; a message with two of them is never bounced.

## SPF and DMARC

A domain that hosts only DearPost addresses publishes SPF `v=spf1 -all` and DMARC `p=reject`. A domain that also has ordinary mailboxes publishes SPF for its mail server, DMARC `p=reject`, and is listed in `-oldmail-own-senders`.
