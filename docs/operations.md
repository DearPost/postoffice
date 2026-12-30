# Operations

Health checks, metrics, logs and shutdown of a running post office.

## Health checks

`/healthz` answers 200 while the process can serve; `/readyz` answers 503 while the office shuts down or when the cache or the database can no longer be written safely: the disk failed a flush, and the office must be restarted once the disk is well. Both are on `-metrics-listen` and also on the public listener.

## Metrics

`-metrics-listen` takes `host:port` or `unix:/path`. A socket in a directory of its own is the narrowest: the office makes it for its own user and group, so the directory's group decides who else reads the metrics, and in a container no port is opened. An address that cannot be opened is logged as an error, and the office runs without metrics.

`/metrics` (only on `-metrics-listen`) has aggregate counters in Prometheus format:

- envelopes received, forwarded, refused (by the limit that was hit) and answered as repeats of letters accepted before;
- uploads;
- returns;
- cache usage: held, charged to shares, and freed since the top of the hour;
- memory by pool (`dearpost_memory_in_use_bytes{pool="senders"|"pickups"|"returns"|"unauthenticated"}`);
- the database writer: `dearpost_writer_p999_seconds`, the time it was busy in `dearpost_writer_busy_seconds_total` (a second in each second is all it can do), the answer step it sets in `dearpost_answer_step_seconds`, and `dearpost_ack_batches_total`;
- requests by route and status class;
- requests accepted without the host they are made for ([below](#requests-without-a-host)).

No addresses, no IP addresses, no per-sender or per-domain figures, nothing per user.

Alert on `dearpost_returns_oldest_pending_seconds` above a day or two: another post office has not taken returns for that long, and they are given up after 7 days (`dearpost_returns_given_up_total`).

Three other pages explain the metrics of their topics:

- [Sizing the cache](envelopes.md#metrics): whether the cache size fits, and refusals by limit;
- [Limits](limits.md#when-a-limit-is-reached): refusals by the limits that people should never meet;
- [Key transparency](key-transparency.md#metrics): the state of the log and of the logs this office witnesses.

## Requests without a host

Apps sign every request for the post office it goes to. Test versions from before that did not, and a post office that such an app's owner left can pass a request of theirs on to this one within 5 minutes and read their inbox here. The office still takes these requests and counts them in `dearpost_requests_unnamed_host_total`, in all and never by whom.

Set `-require-signed-host` at the public release of the apps, once the number stands still for a week. An app that has not been updated by then is answered 401 and gets no letters until it is, and letters nobody takes for 7 days go back to their senders.

An office of a release that does not know the host answers 401 to every request of a newer app. So update the office before the apps, and do not go back to such a release once newer apps are in use.

## Being told of trouble

`dearpost-watch`, a program of this repository, looks at one or two post offices from outside and from inside and writes an email to their owner when something stays wrong ([Watching post offices](watch.md)).

## Logs

The office logs no client IP addresses, and keeps none. Its HTTP servers drop the lines the standard library would write with a client's address (TLS handshake errors, handler panics), and the office logs a panic itself: the method and route of the request, the kind of the panic and the stack, never an address or content. The kind is the message of an error of the Go runtime, such as an index out of range, and of any other panic only the type of its value. Panics of open streams and of old email's connections are logged the same way, without a route. Keep the reverse proxy's logs free of them too ([Behind a reverse proxy](deploy.md#behind-a-reverse-proxy)).

## Shutdown

On `SIGTERM` the office stops accepting, closes open streams so devices reconnect elsewhere or later, finishes the writes in flight and closes the database. `-drain-timeout` sets how long it waits for requests in flight.

## Protocol version

The protocol is at v0: until v1 a later version may change it in ways this one does not understand.
