# jev-decision-layer
Shared client, questions, decisions log and measurement harness for typed decision-model checks

## Running the server: `jev serve`

`jev serve` runs the decision layer's HTTP server. It reads its settings from the environment
first, so a missing or invalid setting stops it with exit 2 before anything else happens. It then
checks that the decisions log's schema is current, closes that connection, and serves
`POST /v1/systemone` and `GET /healthz` under uvicorn until it is stopped. A schema that is behind
exits 4, and a database it can't reach exits 3.

Its environment:

| Variable | What it is |
|---|---|
| `JEV_HOST` | The name callers reach the server by. A request whose `Host` header names anything else is refused. Required. |
| `TYPESAFE_API_KEY` | The real TypeSafe key, which only the server holds. Required. |
| `JEV_PORT` | The port to listen on, 1 to 65535. Default 8470. |
| `JEV_BIND` | The address to listen on. Default `127.0.0.1`. |
| `JEV_GRACE_SECONDS` | How long a stop waits for requests in flight before cutting them off, 1 to 15. Default 5. |
| `PGHOST`, `PGDATABASE`, `PGUSER` and libpq's other `PG*` variables | The decisions log's database, read by libpq. |

A bad setting is reported as `jev: setting <VAR> is missing or invalid`. The value itself is never
printed.

### Stopping

On SIGTERM or Ctrl-C the server stops taking connections and gives requests in flight the grace
period to finish. A request still running when the grace runs out is cut off. If TypeSafe had
already answered it, the answer is recorded and sent as usual. Otherwise it is recorded with the
error `server stopping`, and its caller gets 503 `{"error":"server stopping","record_id":N}`.
When the grace runs out, uvicorn logs `Cancel N running task(s), timeout graceful shutdown
exceeded` and one `Exception in ASGI application` traceback for each request it cut off. Those
lines are expected.

After the grace, the server waits up to 10 seconds more for the last records to be written. Any
write still unfinished then is lost, and the server prints
`jev: record writes unfinished at shutdown: N` to stderr.

A server stopped by SIGTERM ends by that signal rather than with exit 0, so a shell reports status
143. A second Ctrl-C while it is stopping skips the wait for records, and their writes may be lost.

A caller that hangs up before its answer is recorded as `abandoned`, and `GET /healthz` reports how
many requests were abandoned since the process started.
