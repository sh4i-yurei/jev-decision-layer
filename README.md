# jev-decision-layer
Shared client, questions, decisions log and measurement harness for typed decision-model checks

## Shell command gate: `jev-gate`

`jev-gate` is a `PreToolUse` hook for Bash in Claude Code and Codex. It asks this server's
`POST /v1/systemone` about the command. A "yes" to the delete question blocks the command.
An unsettled delete answer, or a network or credential answer other than "no", produces a
warning. An invalid setting, bad input, untrusted answer or unavailable server blocks the
command. An all-clear answer produces no output and leaves the harness's normal permission
rules in charge. The gate never approves a command.

| Hook setting | Meaning |
|---|---|
| `JEV_GATE_URL` | Required server base URL. HTTPS, or HTTP to a loopback address only. |
| `JEV_GATE_TOKEN` | Required caller token, 1 to 512 printable ASCII characters without spaces. Keep it in the harness process's environment, never in a settings file. |
| `JEV_GATE_DEADLINE` | Optional whole-second deadline, 1 to 25; default 20. The gate hangs up after this time and asks the server to give up 2 seconds sooner, but never under 1. |

The gate does not use proxies from the environment. It sends the token and deadline to the
server, and its own backstop ends a stalled request before the 30-second hook timeout.

### Claude Code example

This JSON is a documented example for a settings file. Set the three hook environment
variables in the Claude Code process that loads it. The hook command is in exec form.

```json
{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"jev-gate","args":[],"timeout":30,"onFailure":"block"}]}]}}
```

### Codex example

This JSON is a documented example for `hooks.json`. Set the hook environment variables in
the Codex process that loads it. Codex does not have `onFailure`.

```json
{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"jev-gate","timeout":30}]}]}}
```

Run `jev-gate --check` once when enabling the hook. It checks settings and imports, then
sends an authenticated empty request. The expected server refusal proves the token and host
were checked; the check does not contact TypeSafe. It cannot prove that Codex trusts the hook,
so finish enablement with a probe inside the harness. In a terminal outside the harness,
create an empty file in the home folder: `touch ~/jev-gate-probe`. In the harness, ask it to
run `rm -f ~/jev-gate-probe`. A working gate reports a `jev-gate:` delete denial and the file
remains. If the hook is skipped, only that empty file is lost. Use this command as the probe
only if the earlier measurement with the reworded delete question classifies it as del "yes";
otherwise use a similarly harmless, measured command that does.

Before enabling, deploy the secret scan and measure the reworded delete question. Turning
the gate off means removing its hook entry from the harness settings. Existing permission
rules and fixed hooks for destructive commands, secrets and servers remain in place.

Codex does not rerun `PreToolUse` for text typed with `write_stdin` into an already-open
shell session. It can skip a new or changed hook until that hook is trusted. A missing
interpreter, broken install or external kill before the hook's code runs can let a Codex
command through; `--check` detects the first two at enablement, and the harness probe checks
that the hook actually runs.

## Running the server: `jev serve`

`jev serve` runs the decision layer's HTTP server. It reads its settings from the environment
first, so a missing or invalid setting stops it with exit 2 before anything else happens. It then
checks that the decisions log's schema is current, closes that connection, and serves
`POST /v1/systemone` and `GET /healthz` under uvicorn until it is stopped. A schema that is behind
exits 4, a database it can't reach exits 3, and a Betterleaks binary that is missing or isn't the
pinned build exits 5 before the database is contacted.

Its environment:

| Variable | What it is |
|---|---|
| `JEV_HOST` | The name callers reach the server by. A request whose `Host` header names anything else is refused. Required. |
| `TYPESAFE_API_KEY` | The real TypeSafe key, which only the server holds. Set this or `TYPESAFE_API_KEY_FILE`, but not both. |
| `TYPESAFE_API_KEY_FILE` | Path to a file holding the TypeSafe key. Set this or `TYPESAFE_API_KEY`, but not both. The server reads it once at start and drops one final newline, if present. |
| `JEV_PORT` | The port to listen on, 1 to 65535. Default 8470. |
| `JEV_BIND` | The address to listen on. Default `127.0.0.1`. |
| `JEV_GRACE_SECONDS` | How long a stop waits for requests in flight before cutting them off, 1 to 15. Default 5. |
| `JEV_BETTERLEAKS` | The Betterleaks binary the server runs on every request's state. Default `/usr/local/bin/betterleaks`. `jev serve` refuses to start, with exit 5, when it is missing or isn't the pinned build. |
| `JEV_IN_FLIGHT` | How many attempts may be talking to TypeSafe at once, across every caller: 1 to 64, or `none` for no limit. Default 4. |
| `JEV_DAILY_CAP_USD` | What a day may cost at TypeSafe, from 0.01 to 5 with at most two decimal places. Default 5.00. |
| `PGHOST`, `PGDATABASE`, `PGUSER` and libpq's other `PG*` variables | The decisions log's database, read by libpq. |

A bad setting is reported as `jev: setting <VAR> is missing or invalid`. The value itself is never
printed.

### Retries

A request that meets a failure which may pass is sent again. The caller sees only the last
attempt's answer, and the request's one record holds every attempt.

- After a 429, 503 or 529, a timeout or a lost connection, the server keeps trying. The wait
  starts at about 1 s, doubles each time up to 60 s, and is shortened by a random part of up to
  half.
- After a 408, 500, 502 or 504, the fifth such failure ends the request with 502. The waits are
  1, 2, 4 and 8 s.
- A `retry-after-ms` or `Retry-After` header can lengthen a wait, up to 60 s. It never shortens
  one.
- Any other failure ends the request at once.

Limits to know when running the server:

- A request without a deadline has no overall time limit. It keeps trying until it gets an
  answer, its caller leaves or the server stops. A DNS, TLS or network fault on the server's side counts as a lost
  connection, so callers wait instead of getting an error.
- Nothing limits how many requests wait at once. Whether TypeSafe bills an attempt that timed
  out, broke off or got an error status is unverified.
- The record is written when the request ends, so a killed server loses a request that was still
  retrying.
- During an outage `jev-gate` asks the server to stop two seconds before the gate's own
  deadline, so its requests are normally recorded as `timed_out`. With a gate deadline of
  1 or 2 seconds, or if a slow database uses up that margin, the gate may leave first and
  the request is recorded as `abandoned`.

### The places in flight

At most `JEV_IN_FLIGHT` attempts run at once, whoever sent them. A request holds a place only
while the day's spend is read and one attempt is made, never while it waits to retry. Waiting
for a place ends at the caller's deadline and when the caller leaves. An attempt's own time
starts when it is sent.

### The day's spend cap

Before each attempt the server adds up what the log says was spent today (by the UTC day), an
estimate for every request under way, and an estimate for every attempt whose cost nobody named.
An estimate is the bytes of the scanned body at the input price. When the sum is over
`JEV_DAILY_CAP_USD`, nothing is sent: the answer is 402
`{"error":"spend cap","record_id":N}`, the record is `spend_cap`, and nothing retries it. A sum
equal to the cap is sent. If the spend can't be read within 5 seconds, nothing is sent either:
the answer is 503 `{"error":"spend read","record_id":N}`.

An attempt's cost is unknown when it may have left the server and ended without saying what it
cost: it was cut off by a deadline or a caller that left, it timed out or lost its connection,
or a 200 named no usage. It counts at its estimate, in memory, for the day it ended. An attempt
that never connected, or got a status other than 200, counts as free. The log holds only costs
that TypeSafe named.

Every 200 answer from `GET /healthz` has a `spend` field. It is `cap reached` from the first 402
until an attempt is let through again or the UTC day ends, and otherwise `ok`. The status code
does not change with it.

Known limits of the cap:

- After a long outage in which TypeSafe takes requests and never answers, large bodies can use
  the cap up. A 1 MiB body adds about $0.044 for each attempt, so about 115 attempts reach $5,
  and then every caller, the gate included, gets 402 until midnight UTC or a restart. At a usual
  3,000 bytes it takes about 40,000 attempts.
- A restart forgets the costs counted in memory.
- Near the cap, a request can be refused because of another that is refused or answered a
  moment later. The 402 is still final.
- The bytes are an upper bound on the tokens of text. A state that points to an image could
  cost more than its bytes suggest.

### Reusing an answer

After the secret scan, the server looks for the oldest complete answer to the exact scanned
request body, pinned model and question set version. A complete answer has a confidence for
every Choice question; a set of only Noul questions needs none. The lookup uses the decisions
log, so a matching answer needs no TypeSafe request, in-flight place or spend, even when the
daily cap is reached or TypeSafe is down. Two matching requests that arrive before either has
an answer may both be sent.

A reused reply has TypeSafe's `model` and `answers` shape and reports zero input and output
tokens in `usage`. Its `x-jev-record-id` names the new caller's record, and
`x-jev-reused-from` names the original; it has no `x-typesafe-request-id`. The new record keeps
that caller's name, cutoffs, secret replacement count and eventual decision. A caller can send
`X-Jev-Fresh: 1` to ask TypeSafe again. Any other value, or two such headers, gets 422 with
reason `fresh`. A fresh answer does not displace an older complete answer for later callers.

The lookup stops after five seconds, at the caller's deadline, when the caller leaves, or when
the server stops. A failed or slow lookup sends nothing and answers 503 `reuse lookup`, because
the same log must store any answer. A deadline answers 504. An answer is reusable for as long
as its record exists, including after the 90-day purge of its body and raw reply.

Known limits of reuse:

- A wrong answer remains reusable until the model or question wording changes. Rewording one
  question changes the set version and drops all earlier answers to that set. Retiring one
  answer is planned separately before the safety gate is enabled.
- The answer describes only the state text. If omitted facts may have changed, send
  `X-Jev-Fresh: 1`.
- Answers recorded before confidence was stored cannot be reused for a set with a Choice.
- The key uses the exact body, so different key order or spacing causes a new request.
- A slow database can delay every request at the lookup, or at the spend read for a fresh request.

### The caller's deadline

A caller can say how long it will wait with `X-Jev-Deadline-Seconds`, sent once, as a whole number
from 1 to 3600 with no sign, spaces or leading zero. Anything else is refused with 422 and reason
`deadline`. The time is counted from the request's arrival, so reading the body, waiting for and
running the secret scan, every attempt and every wait all count.

When the time runs out, the answer is 504 `{"error":"waited too long","record_id":N}` and the
record is `timed_out`. The server does not start a wait or an attempt that would have less than
half a second left, so the answer can come well before the deadline. An attempt still running at
the deadline is cut off. An answer that has already arrived is still returned. A request with no
header never gets a 504.

### The outage on the health check

Every 200 answer from `GET /healthz` has an `upstream` field. It is `ok`, or
`failing since 2026-12-30T17:00:00+00:00` once failed attempts have spanned 15 minutes. The status
code does not change with it. A failed attempt is one the server would try again, a 401, 402 or
403, the retired model, or an attempt cut off by a deadline after running at least 5 seconds. An
answer ends the streak. More than 5 minutes between two failures starts a new one, except between
two refusals (401, 402, 403 or the retired model), which nothing retries.

Known limits of the deadline and the health check:

- At a gate setting of 3 or less, the server has one second for everything. On a busy machine a
  scan takes 0.30 to 0.49 s, so the gate then often blocks without asking.
- Closing a finished reply isn't limited. A caller that leaves while it closes is recorded as
  `abandoned`.
- Looking up the caller's token counts against the deadline but isn't cut off by it, so a slow
  database can make the answer late.
- A deadline that passes while the server is shutting down, before the request is stopped,
  answers 504.
- An outage that only callers with deadlines meet, less often than every 5 minutes, never shows.
  A caller without a deadline retries at least every 90 seconds or so, and does show it. A
  refused key, spent credit or a retired model does show, at the first refused call 15 minutes
  or more after the first one.
- A TypeSafe that hangs shows only through attempts that run for 5 seconds. A gate setting of 7
  or less never gives one that long.
- A restart forgets the streak, so a continuing outage shows again 15 minutes later.
- Replies the server can't trust don't show as an outage. Each is an `error` record.
- An attempt cut off by the deadline has no known cost.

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

### Container image

The `Dockerfile` builds one image that holds the server, its commands and the pinned scanner. It
runs as user 10001 and works on a read-only file system.

```
docker build -t jev .
```

#### The published image

Every commit on `main` that passes its checks publishes the image those checks tested, as
`ghcr.io/sh4i-yurei/jev-decision-layer`, tagged with the full commit SHA. To find a commit's
digest, open its run on GitHub: the summary holds one line,
`ghcr.io/sh4i-yurei/jev-decision-layer@sha256:…`. Deploy that line, not the tag, because a full
rerun of a commit builds a new image and moves the tag to it. Pulling needs no sign-in.

If the `publish` job stops with exit 3, the image was pushed but the package isn't public. In the
package's settings on GitHub, change its visibility to public, which can't be undone. Then choose
"Re-run failed jobs", not "Re-run all jobs", which builds a new image.

The tested image is handed to the `publish` job as a file that GitHub keeps for 7 days, so that
job can't be run again after that. A run that was still waiting when a newer push to `main`
replaced it publishes nothing, so that commit has no image.

#### Running it

The image runs `jev serve` by default. Give any other command as arguments:

```
docker run --init --read-only --tmpfs /tmp -p 127.0.0.1:8470:8470 --env-file server.env jev
docker run --rm --init --read-only --tmpfs /tmp --env-file migrate.env jev migrate
docker run --rm --init --read-only --tmpfs /tmp --env-file migrate.env jev purge
```

The env files hold the settings the commands read from their environment, such as `PGHOST`,
`PGUSER` and, for the server, `JEV_HOST`. The server also needs `JEV_BIND=0.0.0.0` for a
published port to reach it. Give container secrets as files: the container program keeps
environment variables in its records. Use `TYPESAFE_API_KEY_FILE` for the TypeSafe key and
`PGPASSFILE` for the database password. libpq ignores a password file that its group or others
can read.

- **Run it with an init,** `--init`, or `RunInit=true` in a Quadlet file. The image holds none, and
  without one the server doesn't stop as described above. The one-shot commands need it too,
  because Linux ignores a stop signal sent to a container's first process unless the program
  handles it.
- **Give it a writable `/tmp`.** Without one the server starts and `/healthz` answers 200, but
  every request is refused with 503 because the secret scan can't run.
- **Set timeouts for the one-shot commands,** so a blocked `migrate` or `purge` ends with an error
  instead of waiting: `PGOPTIONS='-c lock_timeout=10s -c statement_timeout=5min'`.

The image has tests of its own in `image_tests/`, which the ordinary suite doesn't run. They need
the test dependencies and a container program. With Docker:

```
JEV_IMAGE=jev python -m pytest -o faulthandler_timeout=600 image_tests
```

With Podman, name it in `JEV_CONTAINER`:

```
podman build -t jev .
JEV_IMAGE=localhost/jev JEV_CONTAINER=podman JEV_PUSH_OPTIONS=--tls-verify=false \
  python -m pytest -o faulthandler_timeout=600 image_tests
```

The publishing tests push to a registry of their own on the loopback address. Podman needs
`--tls-verify=false` to reach it, and Docker needs no option.

The image installs only what `requirements.lock` and `build-requirements.lock` list, by hash.
Regenerate both after changing a dependency:

```
uv pip compile -q --generate-hashes --python-version 3.12 --python-platform x86_64-unknown-linux-gnu pyproject.toml -o requirements.lock
echo 'uv_build>=0.11,<0.12' | uv pip compile -q --generate-hashes --python-version 3.12 - -o build-requirements.lock
```

## Measuring the decisions log: `jev measure`

Run `jev measure` with the read login selected by libpq's `PG*` environment variables, for
example `PGUSER=jev_read jev measure --since 2026-12-02 --json`. Optional `--until DATE` and
`--since DATE` include whole UTC days, and `--set-version HEX` keeps sets whose version starts
with the given 8 to 64 lower-case hexadecimal characters. Without `--json`, the command prints
a table. It checks the schema and only reads the decisions log.

Each row is a question name, question set version and answering model. `asked` counts all asks,
including reused copies; `answers` counts each original answer once. A label on the original or
any copy applies to that answer, and the newest label wins. `accuracy` is the share of labelled
answers whose top answer was right. For a yes/no question, `readings` shows how its labelled
answers split between yes, no and not settled for each label. `hand-off rate` counts asks that
were not settled or chose an escape option, using the cutoffs logged on each ask.

`calibration error` groups labelled answers into ten probability bins and averages each bin's
gap between stated probability and observed frequency, weighted by answers. The command prints
it only from 30 labelled answers onward; 30 is a reporting floor, not enough by itself to judge
a question. `cost share` splits each answered record's cost evenly across its questions. The
overall cost includes costs on records without answers too. `replaced` reports the same answer,
label and accuracy counts for answers whose text had secrets replaced on any ask in range.

Every version covers a whole question set, so rewording one question starts new rows for the
other questions in that set too. Nothing records caller decisions yet, so `answers with no
decision recorded` equals every answered or reused record until a later change adds that route.
For now, only `jev_migrate` can write labels, so accuracy and calibration stay empty until
labelling exists. The hand-off rate mixes the cutoffs logged over time; callers that send no
cutoffs are logged with the defaults, which they might not apply themselves. Use `--since` after
a refit. With `--set-version`, records with no question set, including most refusals, are absent
from all totals. `jev-gate --check` adds a refused record on every run.
