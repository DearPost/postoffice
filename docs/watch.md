# Watching post offices

`dearpost-watch` runs beside a post office and writes an email to its owner when something stays wrong, so that the owner knows before people do. It is a separate program in this repository, made for an operator with one server or two. It collects nothing about people: it looks at servers only, and all it keeps for longer than a week is how full they were.

- [What it checks](#what-it-checks)
- [When it writes](#when-it-writes)
- [Ceilings](#ceilings)
- [The weekly letter](#the-weekly-letter)
- [Two servers](#two-servers)
- [Letters between the servers](#letters-between-the-servers)
- [Post offices of others](#post-offices-of-others)
- [What needs root](#what-needs-root)
- [Commands](#commands)
- [Configuration](#configuration)
- [What it costs](#what-it-costs)
- [What it cannot notice](#what-it-cannot-notice)

The emails are in Russian, the language of this project's owner. Every word of them is in `internal/watch/texts.go`.

## What it checks

From outside, over the public addresses, for its own server and the other one:

| Check | How often | Wrong when |
|---|---|---|
| `server` | every minute | nothing on the server answers |
| `site`, `certificate` | every minute | a site answers with an error; a certificate is invalid or ends within 14 days |
| `office` | every minute | the signed description of a domain (PROTOCOL.md, 5.1) is missing, does not verify, has another key than the signed directory lists, or names another API |
| `push` | every minute | the push gateway's description does not verify or has another key than the apps pin |
| `lookup`, `log` | every 5 minutes, every minute once something is wrong | a standing address cannot be looked up with its proof; the newest head of the key transparency log is older than 75 minutes or lacks the cosignatures the directory asks for (section 16) |
| `letters` | every 10 minutes | a letter from one server does not reach the other |
| `mail` | every 10 minutes | the MX of a domain does not answer on port 25 or offers no STARTTLS there, or its certificate has ended |
| `directory` | every hour | the published directory cannot be fetched or does not verify; it counts as the newest for less than 14 days more, since post offices that should confirm it have not (the email names them and says for how long); its validity ends within 45 days, so it has to be signed again (PROTOCOL.md, 15.2 and 15.6) |
| `network`, `clock` | every 10 minutes, `network` also whenever a server does not answer | most of the hosts outside do not answer; the clock is off by more than 30 seconds |
| `watcher` | every minute | the other watcher does not answer, or stands still |

From inside, every minute, on its own server:

| Check | Wrong when |
|---|---|
| `disk` | 85 % of the blocks or inodes are used; from 95 % at once |
| `memory` | less than 6 % is available. A server that only runs the office can ask for more, for example 30 (`limits.memory_percent`), to be told in time that it gets too small. At once when the kernel ended a program for lack of memory, in a container or beside it |
| `container memory` | a container uses 70 % of its `--memory`; from 95 % at once. The files the kernel keeps for it do not count: they give way |
| `connections` | nginx holds 70 % of the connections it can (`limits.connections`, its workers times `worker_connections`; an open app takes two), or the kernel's table of tracked connections is 70 % full; from 95 % at once |
| `container`, `restarts` | a container does not run; Docker started it again by itself in the last 10 minutes |
| `errors` | at least 20 answers of the office in 5 minutes were 5xx, and at least 10 % of all |
| `cache`, `writer`, `returns` | the envelope cache is 70 % full, from 95 % at once; the slowest thousandth of the database transactions of the last hour took over 5 seconds, or the database writer was busy for 70 % of the last minutes; a return has waited for 48 hours |
| `streams` | 70 % of the open apps the server is meant to carry (`limits.streams`) are connected. Not set: not looked at. See [How many open apps](deploy.md#how-many-open-apps) |
| `refusals` | one limit refused 20 times in 10 minutes: a limit of the office, of nginx or of the firewall. See [Ceilings](#ceilings) |
| `firewall` | the rules that `facts.firewall` stands for are not in the kernel |
| `queue` | Postfix does not answer, its queue has 200 messages, or one for the post office is an hour old |
| `backup` | the last one is older than 48 hours |
| `signals` | Apple and Google refused more signals of the push gateway in 10 minutes than they took |
| `metrics`, `facts` | the office's metrics or the figures of the helper cannot be read |

One cause is one problem. While a server does not answer, nothing is said about its site, office or log; while the watcher's own network is down, it reports that and nothing about others.

## When it writes

- After **three failures in a row** of the same check, that is after 3 to 5 minutes for the checks of every minute. What is certain is told at once: a disk that is 95 % full, a container that Docker had to start again.
- Everything that is wrong goes into **one email**: what, on which server, since when, what was seen, who saw it, and what to look at first.
- **Reminders** come after 1, 6 and 24 hours and then once a day.
- **One email when all is well again**, with what was wrong and for how long. A check of every minute has to succeed three times for that, and a problem that comes and goes stays one problem.
- At most **four emails an hour** about problems, and two more for a problem that none of them named. Whatever happens beyond that is in the next one, also what began and ended meanwhile. The weekly letter is apart.
- `dearpost-watch pause` keeps it quiet for a restart that is meant. A pause lasts 15 minutes at most and ends by itself.
- An email that cannot be sent is kept, over restarts too, and tried again after 1, 2, 4, 8 and then every 15 minutes. It then says when it was written. All that waited goes in one email, the newest first; only the weekly letter goes by itself.

## Ceilings

A limit that nobody watches would one day refuse the very people it protects. So everything that can run out is compared with its end every minute, and an email comes well before: at 85 % for the disk and 70 % for the rest. It says how full it was a week ago.

A limit that refuses again and again is told too, by its name and the number of refusals. Only spammers who guess addresses (`oldmail-harvest`) are left to the weekly letter: refusing them is what that limit is for. Two things look alike there, and the email says what speaks for which:

- **You have grown.** Refusals come from many networks, and the open apps and the people have become more. Raise the limit if the server still has room, or take a larger server.
- **Somebody pushes.** They come from one to three networks. The limit does its work, and there is nothing to change.

The number of networks is known for the firewall and nginx only, and it is a number: no address reaches the watcher, a file or an email.

One cause is one problem. More open apps take more connections and more memory, and what is full makes its limit refuse: these are told together, as the first of them.

The highest use of each day is kept for 8 weeks, in percent. From the fourth full week on it tells the pace: the median of the growth between any two weeks, which one odd week does not change. Without a steady growth, or when the end is more than two years away, nothing is said about it.

## The weekly letter

Once a week, on Monday at 09:00 by default, one email says how the week was, so that silence never has to be trusted: when it does not come, the watcher itself has to be looked at.

It has a line or two for each server (whether it works, for what share of the time it answered, free disk, age of the last backup, days left of the certificate) and one line for each incident. It says that there was no trouble only if the checks ran on both servers through the whole week; otherwise it names the time without checks. Pauses are named too, but are no gap.

Then it says how far each server is from its ceilings: the highest use of the week of everything that can run out, the fullest first, in how many weeks or months it is full at its present pace if that can be told, what will be full first, and which limits refused how often.

It never comes twice for one week, whatever restarts or clocks do. If the server was down at that hour it comes once when it is back. The counters and incidents are those of the current week and go with the letter.

## Two servers

With two servers a watcher runs on each. **One writes** (`mail` in its configuration) and **the other hands over** what it saw (`serve`). The one that writes fetches this every minute over HTTPS, so the other needs no way to send email.

Both know a secret of at least 32 characters. The path of the findings and the token in the request are both derived from it, and the secret itself is never sent. Without the right path and token the answer is 404. `dearpost-watch path SECRETFILE` prints the path for the web server in front:

```nginx
location = /watch-0123... {
    proxy_pass http://127.0.0.1:8095;
}
```

While the server that writes is down, **no email can come**. The other watcher remembers what it saw, and the first email after the outage says from when to when the server was down. If you want to know during the outage, check that server from a third place.

Email leaves through the server's own `sendmail` and nothing else.

## Letters between the servers

Two standing addresses, one at each office, send each other a letter every 10 minutes. Each is sealed, sent, fetched, opened and acknowledged by the same client library as the conformance checks use, so nothing stays at the offices. The letters are replies to each other and take nothing from the budget of first letters. Each address keeps 20 one-time prekeys and refills them from 10, and an exchange uses one ([Limits](limits.md)).

Register them once, with grants, which a post office takes in its mode `closed` ([Registration](registration.md)). Take names that say nothing and that nobody would guess:

```bash
printf '%s\n' "$GRANT_ONE" "$GRANT_TWO" | dearpost-watch register
```

Each line is the link that `postoffice grant-name` prints, or `ADDRESS=CODE`. The keys are in the file `letters` of the configuration, readable by the watcher only. Without the file, `lookup`, `letters` and the part of `log` that needs a proof are not checked. In emails the addresses are never named.

## Post offices of others

If `review` is in the configuration, the watcher that writes looks once a day at every post office in the signed directory that is neither one of `servers` nor in `review.skip`. Your own post offices are never looked at in this way: they are only watched for outages.

It **only looks**: the read-only checks of `dearpost-conformance`, GET requests that create nothing. The result is one line in the weekly letter. An email of its own comes only when an office failed the same check on 3 days in a row, once. The watcher never changes or signs the directory, never proposes to remove anybody, and people see nothing of it. **A person decides what follows**, and should first write to whoever runs that office: a mistake or an outage is no reason to leave the directory.

To look at one post office by hand, for example before it is listed, use the command of the protocol repository. It sends nothing to anyone:

```bash
cd protocol/go && go run ./cmd/dearpost-conformance -domain example.org
```

It prints a line for each check (`PASS`, `FAIL`, `WARN` or `SKIP`, the check, the section of PROTOCOL.md and what was seen), then the API, the fingerprint of the domain key and the counts. The exit status is 1 if a check failed. `-json` prints the same for programs.

## What needs root

The watcher talks to the network, so it runs as a user without rights. The state of the containers, the mail queue and the time of the last backup are for root only. A second process, `dearpost-watch facts`, reads them every minute and writes a few figures into a file for the watcher. It needs root for the socket of Docker, which gives whoever may open it the whole server, and that is why the watcher itself must not have it. The helper sends Docker GET requests only and sends nothing over a network. To show its firewall, the kernel wants the capability `CAP_NET_ADMIN`; without `facts.firewall` the helper needs none.

| It reads | How |
|---|---|
| containers | `GET /containers/NAME/json` on Docker's socket: running or not, restarts, the limit of its memory; what it uses is in `/sys/fs/cgroup` |
| firewall | `nft -j list` for the counters `refused_*` of the table `inet dearpost`, and how many entries its sets `from4` and `from6` have: the networks refused in the last 10 minutes. The table is yours to make; ours is described below |
| nginx | a socket on which nginx sends a line for each refusal, see below |
| push gateway | its line of counters in the container's log, every 10 minutes |
| mail queue | `postqueue -j`: the number of messages, and when the oldest for `queue_domains` came. No address is kept |
| backup | the time in a file that the backup writes when it is done, or the time of the file |

**What nginx refuses.** nginx cannot count this itself, and its error log names the visitor. So it sends the helper one datagram for each refusal, with the name of the limit (`streams`, `together` or `requests`) and a number from 0 to 99 made from the network, which tells one network from many and leads back to none. When very many come at once some are lost, so the count is the least there were. `limits.connections` and `inside.web` belong to it:

```nginx
map "$limit_req_status $limit_conn_status $dearpost_streams" $dearpost_refused { ... }  # the name, or nothing
split_clients $dearpost_address $dearpost_network { 1% 0; 1% 1; ... * 99; }
log_format refused escape=none "$dearpost_refused $dearpost_network";
access_log syslog:server=unix:/run/dearpost-watch-facts/nginx.sock,nohostname,tag=nginx refused if=$dearpost_refused;

server {
    listen 127.0.0.1:8097;
    location = /status { stub_status; }
}
```

**The firewall.** A counter `refused_new` for connections that came too fast, `refused_open` for too many open at once, `refused_out` for what the containers may not open. Any names work: an email calls them `firewall-NAME`.

The office's metrics come from a unix socket whose folder belongs to the watcher's group ([Operations](operations.md#metrics)).

Run both under systemd, locked down: `ProtectSystem=strict`, `NoNewPrivileges=yes`, an empty `CapabilityBoundingSet=` (`CAP_NET_ADMIN` for a helper that reads the firewall), `MemoryMax=`, and for the helper `IPAddressDeny=any`, or `PrivateNetwork=yes` if it does not read the firewall: another network has another firewall. Two things follow:

- `NoNewPrivileges` switches off the setgid bit that lets any user hand an email to Postfix. Give the watcher that writes `SupplementaryGroups=postdrop` and `ReadWritePaths=/var/spool/postfix/maildrop`, and the helper `SupplementaryGroups=postdrop` for `postqueue`.
- Use `KillMode=mixed`, so that an email being handed over is finished before the watcher stops.

## Commands

`Dockerfile.watch` builds the program, a single file for the server itself. Each command takes `-config FILE` before anything else (default `/etc/dearpost-watch/config.json`).

| Command | What |
|---|---|
| `run` | Watch until stopped. |
| `facts` | The helper, as root. |
| `look` | Do every check once and show what it saw. Sends nothing except the letter between the servers. |
| `status` | How the watcher is: its last round, what is wrong now, emails that wait. Exit status 1 if it does not do its work. |
| `register` | Create the standing addresses from grants on standard input. Can be run again. |
| `pause [15m]`, `resume` | Be quiet for a restart that is meant. |
| `test-letter` | Send an email now. |
| `path SECRETFILE` | The path at which findings are handed over. |

Run `look`, `register` and `test-letter` as the user the watcher runs as: `runuser -u dearpost-watch -- ...`.

## Configuration

A JSON file. An unknown field is an error. The watcher that writes, on a server with an office behind Postfix:

```json
{
  "server": "one",
  "state_dir": "/var/lib/dearpost-watch",
  "time_zone": "Europe/Bratislava",
  "outside": ["https://a.example/", "https://b.example/", "https://c.example/"],
  "directory": {"url": "https://example.org/v0/directory", "server": "one", "keys": "/etc/dearpost-watch/directory-keys.txt"},
  "servers": [
    {"name": "one", "sites": ["https://example.org/"], "domains": ["example.org"], "api": "https://example.org", "log": "example.org", "mail": ["example.org"]},
    {"name": "two", "sites": ["https://example.net/"], "domains": ["example.net"], "api": "https://example.net", "log": "example.net"}
  ],
  "inside": {"disks": ["/"], "metrics": "unix:/var/lib/dearpost-metrics/office.sock", "web": "http://127.0.0.1:8097/status", "facts": "/run/dearpost-watch-facts/facts.json",
             "containers": ["dearpost"], "queue": true, "backup": true},
  "facts": {"file": "/run/dearpost-watch-facts/facts.json", "docker": "/run/docker.sock", "containers": ["dearpost"],
            "postqueue": "/usr/sbin/postqueue", "queue_domains": ["example.org"], "backup": "/var/backups/dearpost/done",
            "firewall": "/usr/sbin/nft", "web_refusals": "/run/dearpost-watch-facts/nginx.sock", "web_group": "www-data"},
  "limits": {"streams": 3000, "connections": 16384},
  "letters": "/var/lib/dearpost-watch/letters.json",
  "send_letters": true,
  "review": {"skip": []},
  "peer": {"name": "two", "url": "https://example.net", "secret": "/etc/dearpost-watch/secret"},
  "mail": {"addresses": "/etc/dearpost-watch/mail.json", "weekly": {"day": "monday", "time": "09:00"}}
}
```

The other watcher has `"serve": {"listen": "127.0.0.1:8095", "secret": "/etc/dearpost-watch/secret", "peer": "one"}` in place of `peer`, `mail`, `letters` and `review`. With one server, leave `peer` out.

| Field | Meaning |
|---|---|
| `every` | Time between two rounds (default `1m`), give or take a sixth, so that two watchers do not ask in step. |
| `outside` | At least two `https` addresses of independent hosts. They tell a broken network of this server from a broken server, and the right time. |
| `directory.url`, `directory.server` | The URL of the directory, and which of `servers` answers it. |
| `directory.keys` | The directory keys, `name key` on each line. |
| `servers[].log` | The name of the office's key transparency log: its first domain. |
| `servers[].mail` | Domains whose MX takes ordinary email. Port 25 has to be open for outgoing connections. |
| `servers[].push`, `push_key` | The origin of a push gateway, and the SHA-256 in hex of the key the apps pin. |
| `mail.addresses` | A file with `{"from": "...", "to": ["..."]}`, so that addresses stay out of the configuration. |
| `limits` | The figures of [What it checks](#what-it-checks), for example `{"disk_percent": 80, "backup_age": "36h"}`. The names are in `internal/watch/config.go`. |

## What it costs

Measured with two post offices and two watchers on one machine (`DEARPOST_WATCH_LOAD=1 go test -run TestLoad -v ./internal/watch`):

- each office answers 5 requests a minute;
- both watchers together move 6 MB an hour, with TLS;
- watchers and offices together use under 3 seconds of CPU time an hour for it, on an Apple M-series core;
- against real servers with five sites, a watcher takes 23 MB of memory and 3 to 4 seconds of CPU time an hour.

A watcher makes new connections in every round, because only a new connection shows the certificate that the server has now. Within a round it reuses them.

## What it cannot notice

- **The server that writes is down, or both are.** No email comes until it is back.
- **Its email is accepted by the local mail server and lost later**, for example as spam. The weekly letter is there for this.
- **What only people on other networks see**: a route or a resolver that is broken for them and not for the servers.
- **What is wrong in the apps**, or on one phone. That a signal reached Apple or Google does not mean that a phone woke up.
- **An office that lies.** The checks find outages and mistakes. Deceit is found by the apps, which compare signed heads of the log (PROTOCOL.md, section 16).
- **Anything shorter than about three minutes**, on purpose.
