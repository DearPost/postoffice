# Running a post office

This page takes an operator from a first start to a post office that people can use: the steps in order, the DNS records that point a domain at the office, and running it behind a reverse proxy or in Docker.

- [Steps](#steps)
- [Pointing a domain at the office](#pointing-a-domain-at-the-office)
- [Changing the name of the API](#changing-the-name-of-the-api)
- [Clock](#clock)
- [Behind a reverse proxy](#behind-a-reverse-proxy)
  - [nginx](#nginx)
  - [Apache](#apache)
  - [Other proxies](#other-proxies)
- [How many open apps](#how-many-open-apps)
- [Docker](#docker)

## Steps

A post office is one program with one data directory. To run one:

1. Start it with its domains, its public URL and its data directory ([quick start](../README.md#quick-start)), and run it behind a reverse proxy named with `-trusted-proxy` ([Behind a reverse proxy](#behind-a-reverse-proxy)), or alone with `-acme`.
2. Choose how people get addresses, and register the first one ([Registration](registration.md)).
3. Back up its keys and its database (`postoffice backup`), and upgrade and restore it as [Data, backups, upgrades and restores](data.md) says.
4. Reserve the names of the mail server's own mailboxes and of people who should get their own name ([Reserved names](reserved-names.md)).
5. For old email, let the domain's Postfix pass it to the office over LMTP ([Postfix in front of the office](old-email.md#postfix-in-front-of-the-office)), or make the office the MX with `-smtp-listen`.
6. For domains hosted for their owners, run the counting resolver ([Hosted domains](hosted-domains.md#setting-up-bind)).

[Configuration](configuration.md) lists every flag.

## Pointing a domain at the office

The app and other post offices find the office once the domain points to it. For a domain to point at this office, publish either:

- an SRV record `_dearpost._tcp.<domain>` to the office host, for example `_dearpost._tcp.example.org` to `post.example.org`; or
- `/.well-known/dearpost` on the domain itself, for example `https://example.org/.well-known/dearpost`, passed to the office. The office answers it at `/.well-known/dearpost?domain=<domain>`.

A domain hosted for someone with an address here is added from the app instead ([Hosted domains](hosted-domains.md)).

## Changing the name of the API

Apps sign every request for the host of the API they know, and the office takes only requests for hosts in its own configuration (PROTOCOL.md, 9.2): otherwise a post office that a person left could pass a request of theirs on to the new one. So when `-api` changes, for example from `https://post.example.org` to `https://example.org`:

1. Keep the old name pointing at the office, with its certificate, and name it in `-api-others https://post.example.org`. Apps go on using it until they have read the new descriptor.
2. Put the new name into `api` of the [watcher](watch.md). The owners of domains hosted here must change their SRV records to it: the office takes a record with any other name for one that points away ([Hosted domains](hosted-domains.md)).
3. Take the old name out of `-api-others` before you give it up or let another post office have it: requests made for it are good here for as long as it is listed.

A request for a name that is not listed is answered 401 `unauthorized`. The apps that use the name then neither send nor get letters until it is listed again: what people wrote waits on their devices, and what waits here goes back to its senders after 7 days.

## Clock

Every answer of the office carries its time in the `Date` and `DearPost-Time` headers, which apps correct their clocks by, so keep the host's clock synchronised.

## Behind a reverse proxy

Behind a reverse proxy every connection comes from the proxy. Name it with `-trusted-proxy` (`DEARPOST_TRUSTED_PROXY`).

Without it every client seems to be the proxy, and the limits per client address and network become one limit that all clients share, so a single busy client holds back everyone. These are the limits on registrations, lookups, prekey claims, reports, requests and connections in flight, and a witness's cosign requests.

With it, on connections from that address only, the client is the last `X-Forwarded-For` entry, the one the proxy appended. What a client puts in the header itself comes before it and is ignored, and from any other address the header means nothing.

When the office runs in Docker with its port published on loopback (`-p 127.0.0.1:8080:8080`), it sees the proxy's connections coming from the gateway of its Docker network ([Docker](#docker)).

### nginx

nginx is the better choice: every open app holds a connection, and nginx needs far less for each than Apache ([How many open apps](#how-many-open-apps)). With the office listening on loopback (`-listen 127.0.0.1:8080 -trusted-proxy 127.0.0.1`), nginx 1.25.1 or later:

```nginx
worker_rlimit_nofile 65536;
# A reload lets the streams of open apps go on for this long.
worker_shutdown_timeout 10m;
events { worker_connections 8192; }

http {
    # No client addresses: nginx writes one into every error of a request.
    access_log off;
    error_log /dev/null crit;

    map $http_upgrade $connection_upgrade {
        default "";
        ~*^websocket$ upgrade;
    }

    server {
        listen 443 ssl;
        listen [::]:443 ssl;
        http2 on;
        server_name post.example.org;
        # ssl_certificate and ssl_certificate_key as for any site
        large_client_header_buffers 4 16k;

        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_pass_header Date;
        # Letters pass through and are never kept in files.
        proxy_request_buffering off;
        proxy_buffering off;

        location /.well-known/dearpost { proxy_pass http://127.0.0.1:8080; }
        location /v0/ {
            proxy_pass http://127.0.0.1:8080;
            client_max_body_size 34m;   # envelopes up to 32 MiB with their framing
            proxy_read_timeout 300s;
        }
        location = /v0/stream {
            proxy_pass http://127.0.0.1:8080;
            proxy_buffer_size 8k;
            proxy_read_timeout 120s;    # the office pings every 45 seconds
        }
    }
}
```

- `proxy_pass_header Date` keeps the time of the office, which apps correct their clocks by.
- An open app takes two connections of nginx, one from the app and one to the office, so each worker carries half of `worker_connections`.

### Apache

With the office listening on loopback (`-listen 127.0.0.1:8080 -trusted-proxy 127.0.0.1`), the virtual host of the office's host name, with TLS as for any site, needs Apache 2.4.47 or later with `mod_proxy` and `mod_proxy_http`:

```apache
<VirtualHost *:443>
    ServerName post.example.org
    # SSLEngine, certificate and key as for any site

    ProxyRequests     Off
    ProxyPreserveHost On
    ProxyAddHeaders   On
    ProxyPass        /.well-known/dearpost http://127.0.0.1:8080/.well-known/dearpost
    ProxyPass        /v0/ http://127.0.0.1:8080/v0/ upgrade=websocket timeout=120
    ProxyPassReverse /v0/ http://127.0.0.1:8080/v0/

    # Envelopes up to 32 MiB with their framing.
    LimitRequestBody 35651584

    # No client addresses in Apache's logs for the office.
    SetEnvIf Request_URI "^/(v0/|\.well-known/dearpost)" dearpost
    CustomLog ${APACHE_LOG_DIR}/access.log combined env=!dearpost
    ErrorLogFormat "[%t] [%-m:%l] %M"
</VirtualHost>
```

- `ProxyAddHeaders On` (the default) makes Apache append the address of the connecting client to `X-Forwarded-For`.
- `upgrade=websocket` carries the device streams on `/v0/stream`. The office pings them every 45 seconds, within the 120-second `timeout`.
- Apache passes `Content-Length` through as long as `proxy-sendchunked` is not set. A witness needs it: it refuses cosign requests (`/v0/federation/kt/cosign/{witness}`) without it.
- Every `CustomLog` that sees the office's requests, a server-wide one included, must skip them (`env=!dearpost`), and the error log format leaves out the client's address. Check after a test request that no log line names it.

### Other proxies

Any other proxy is set up the same way:

- pass `/.well-known/dearpost` and `/v0/` through;
- allow WebSocket upgrades on `/v0/stream`;
- append the client's address to `X-Forwarded-For`;
- allow request bodies of 34 MiB;
- keep `Content-Length`;
- turn off its access log for the office.

## How many open apps

An app holds one stream to the office while it is open: on a phone for minutes, on a computer all day. Around delivery hours many are open at once, so this number, and not the number of people, is what a small server runs out of first.

- With nginx in front, count 160 KB of memory for each open app: about 100 KB in nginx and the kernel, about 55 KB in the office. 500 MB of free memory carry about 3,000.
- Apache gives a thread or a process to every stream. With its usual limits, 150 with `mpm_event` and fewer with `mpm_prefork`, it stops answering anybody once that many apps are open.

`dearpost_streams_open` in the [metrics](operations.md#metrics) says how many are open now. Put the number your server is meant to carry into `limits.streams` of the [watcher](watch.md), and it writes at 70 %.

## Docker

The image is built from the directory that holds both this repository and `protocol`:

```bash
docker build -f postoffice/Dockerfile -t dearpost/postoffice .
docker run -v dearpost:/var/lib/dearpost -p 127.0.0.1:8080:8080 dearpost/postoffice \
  -domains example.org -api https://post.example.org -trusted-proxy 172.17.0.1 -registration closed

docker build -f postoffice/Dockerfile.pushgateway -t dearpost/pushgateway .
docker volume create dearpost-push
docker run --rm -v dearpost-push:/var/lib/dearpost-push dearpost/pushgateway -init
docker run -v dearpost-push:/var/lib/dearpost-push -v ./secrets:/secrets:ro -v ./protocol/directory/keys.txt:/directory-keys.txt:ro \
  -p 127.0.0.1:8080:8080 dearpost/pushgateway \
  -url https://push.example.org -client-ip-header X-Real-IP -trusted-proxies 172.17.0.1 \
  -apns-key /secrets/AuthKey.p8 -apns-key-id ABC123DEFG -apns-team-id TEAM123456 -apns-topics app.example.ios \
  -directory-url https://dearpost.org/directory/v0.1.cbor -directory-keys /directory-keys.txt
```

Both ports are published on the loopback address only, for a reverse proxy on the same host; clients must not reach the office or the gateway around the proxy. A container sees the proxy's requests coming from the gateway address of its Docker network, 172.17.0.1 on the default bridge, which `-trusted-proxy` names; with `--network host` it is 127.0.0.1.

The office's data lives in the named volume `dearpost`; back up what [Data, backups, upgrades and restores](data.md#the-data-directory) lists. The gateway's secrets live in the named volume `dearpost-push`; back it up. The gateway image declares no anonymous volume, so a container started without the volume fails at once instead of running with keys that vanish with it.

The image runs without root, so mail services listen on high ports inside the container (by convention LMTP 2424, SMTP 2525, policy 2526, socketmap 2527, milter 2528). Map port 25 of the host to 2525 when the office itself is the MX. A front Postfix on the host reaches the container's published ports on loopback; list the Docker bridge network in `-trusted` if the office sees its requests from there.
