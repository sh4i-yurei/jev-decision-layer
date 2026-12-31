# Architecture

How the pieces of this repository fit together, and what each one must not do. When a change
doesn't fit this, change this file first, on purpose, in the same commit.

Most of the pieces below are designed but not yet built. They arrive in five builds: the package
skeleton and questions module first, then the decisions log, the server's core, waiting and the
cap on requests in flight, and last the measurement harness. A row describes the piece as it will
be. When a build changes how the pieces fit, it changes this file.

## The shape

Every typed decision-model check reaches TypeSafe's Jev model through one server. The server
speaks TypeSafe's own `POST /v1/systemone`, so a tool only needs its endpoint setting pointed at it.
Each caller sends its own token, and the server swaps that token for the real TypeSafe key, which
only the server holds. Before a request leaves, the server checks that it names the pinned model and
that its questions follow the question rules. It also replaces any secret in the request's text.
It then forwards the request, waiting through rate limits and outages instead of giving up, and
checks the reply before trusting it. Every request and its outcome is written to a PostgreSQL
decisions log before the answer goes back. A measurement harness reads that log, and nothing else,
to show how well each question performs.

The server runs as one container on a single host, so one process holds the cap on requests in
flight and one counter holds the daily spend. A CI job that needs it starts its own copy as a step,
with its own log.

## The pieces

| Piece | Responsibility | Interface | Fails how | Must not |
|---|---|---|---|---|
| `pin.py` | Name the model and scanner pins every request uses | Model, endpoint, input price, request ID header, and Betterleaks URL and SHA-256 constants | — | Be duplicated: no other file names a model or scanner version |
| `wire.py` | Build the request body and check a reply's model, answers and usage | Pure JSON parsing, body, reply, usage, cost and retired-model functions | Raises `ReplyError` on an untrusted reply | Send a request, read the log or turn a bad reply into an answer |
| `questions.py` | Hold every question this package asks, and refuse a question that breaks the rules | Typed Noul and Choice definitions with wording, criteria, options and cutoffs; a version hash of each set; a rule check the server also applies to incoming requests | Raises on a Score question and on a Choice with no "other" or "unknown" option | Send anything, or read the decisions log |
| `intake.py` | Turn a caller's headers and body into an accepted state and question set or the refusals to return | `check_headers` for the encoding, cutoffs and `X-Jev-Deadline-Seconds` headers, `check_body` for the body; `Accepted` with the request's state and no body, the question set and whether cutoffs were named, or `Refused` with a status and refusals that write themselves as the record text and the response body; the request rules' messages | Returns `Refused` (415 for an encoding, 422 for everything else) instead of raising on a bad request | Send the received bytes on, open a connection, or read the decisions log |
| Decisions log | Record every request and its outcome, record the caller's decision on an answer, hold the daily spend counter and the labels table, and reuse an earlier answer to the same question | `schema.py`, `decisions.py` and `migrations/`; a write that returns only after the record is stored; a lookup by request hash; the `record_decision` database function for the caller's decision; a labels table with the latest label per question; a `callers` table that keeps only the SHA-256 hash of each caller's token, with one active token per name, and `callers.py`'s lookup of a caller from its `Authorization` value; a purge function that clears old bodies | A failed write raises, so no answer exists without its record | Store a secret value or a caller's token; delete a record (only the purge clears old bodies); let the runtime login write a label |
| Secret scan (`scan.py`) | Replace secrets before an accepted state is sent | The server runs it on every accepted request, and `jev serve` checks the binary's hash at start. One Betterleaks run over state strings, object `key: value` pairs and question text, each in four blanked copies for the controls, token, value and URI rule families. Each family keeps only its rule's alphabet, since a list of blanked punctuation misses unseen terminators. Findings are mapped by byte offset; their trailing terminator is trimmed before mapping because the scanner includes it in some matches. The work on either side of the scanner runs in worker threads from the caller's pool. | Refuses on a failed scan or personal path; `secret_span` for a cross-string finding, `secret_key` for equal rewritten keys, and `secret_question` for a finding in question text | Pass text on when the scan did not finish; run with the caller's environment or honour an allow comment; record a matched value; work on a state on the event loop |
| `upstream.py` | Send a checked request to TypeSafe, try again while its failure may pass, and turn the result into a record | One uncompressed HTTP call per attempt, with the real key; a capped raw reply; `retry_class` sorts each attempt into `unlimited` (429, 503, 529, a timeout or a lost connection), `limited` (408, 500, 502, 504, five attempts) or `final`; `wait_for` doubles the wait from 1 s to 60 s with jitter for `unlimited`, waits 1, 2, 4 and 8 s for `limited`, and lengthens either when the reply asks, by at most 60 s; `Progress` holds a request's attempts for a caller that leaves or a stop; with a deadline, no wait or attempt starts with less than 0.5 s left and a running attempt is cut off at it | Reports request failures, oversized replies, bad statuses and untrusted answers as errors, once no further attempt is due | Retry a `final` failure; fall back to any other model; hold a connection, or a slot in the cap, while waiting |
| Reply check | Decide whether a reply can be trusted | Takes the request and the reply, returns the answers or an error | Any mismatch in model, answers, option names, probabilities or token counts is an error | Turn a bad reply into an answer |
| `limits.py` | Limit the attempts in flight across every caller, and refuse an attempt that could take the day's spend past the cap | `Limits`, one per server process, and a `Claim` per request; `JEV_IN_FLIGHT` places (default 4, `none` for no limit) and `JEV_DAILY_CAP_USD` (default and highest 5.00); a claim's one reservation is the scanned body's bytes at the input price; it is given the function that reads the spend and does no I/O of its own | A request waits for a free place until its deadline; a sum over the cap is `spend_cap` and 402; a spend read that fails or takes over 5 s is `error` with `spend read` and 503; an attempt whose cost nobody named counts at its estimate, in memory, for that UTC day; the write of the record, not the request, gives the reservation back | Hold a place over a retry wait; send when the spend can't be read; write an estimate into `cost_usd` |
| Server | Take a caller's request, run it through the pieces above, and return the answer; record a caller that leaves and a request cut off by a stop | `server.py`'s `Settings` and `make_app`; `POST /v1/systemone`, which runs intake, then the secret scan (two at once, on the app's own two threads), then a bounded reuse lookup unless `X-Jev-Fresh: 1` was sent, then the forward of the scanned state on a miss; a reused reply is rebuilt from stored answers with zero usage; `GET /healthz` with the count of abandoned requests since the process started and, in `upstream`, since when TypeSafe has been failing, and in `spend` whether the day's cap has been reached, caller tokens; every record write runs as a tracked task that a cancelled request can't cancel; on shutdown the lifespan drain waits, for at most 10 s, for the requests in flight and then their writes | This build answers 401, 403, 404, 405, 410, 413, 415, 421, 422, 500 log, 502 and 503, including the scan's 422 `personal_path`, `secret_span`, `secret_key` and `secret_question`, its 503 `scan`, 503 `reuse lookup`, and 503 `server stopping` for a request cut off when the grace runs out; a caller that leaves mid-body, mid-scan, mid-lookup or mid-forward gets an `abandoned` record and no answer; writes unfinished at the drain's deadline are counted on stderr; 504 waited past the caller's `X-Jev-Deadline-Seconds`; 402 spend cap and 503 `spend read` | Serve a request without a valid caller token, a `Host` other than its own name, or with an `Origin` header; leave a lookup or forward running after its request ends; hold the shutdown past the drain's deadline |
| Commands | Start the server, run migrations, run the 90-day purge, add and revoke caller tokens, and measure the log | `jev serve` (reads the server's settings, checks the scanner binary, checks the schema, then serves under uvicorn until stopped), `jev migrate`, `jev check-schema`, `jev purge`, `jev caller add <name>` (prints the new token once), `jev caller revoke <name>` and `jev measure` in the image; connection only from libpq's environment | Exit 2 for usage, for a missing or invalid server setting, for an unknown question set or for a caller name that is malformed, already has an active token, or has none to revoke; 3 for database errors, 4 for schema mismatch, 5 for a scanner that is missing or isn't the pinned build, and 1 for bugs | Run migrations or the purge from inside the server; take a password on the command line; write labels |
| Measurement harness | Report each question's accuracy, calibration error, hand-off rate and cost | `measure.py` reads the decisions log through its read-only login for `jev measure` | — | Read anything but the decisions log; write to it |
| `gate.py` | Check a Bash command through the Jev server before Claude Code or Codex runs it | `jev-gate` PreToolUse hook; `JEV_GATE_URL`, `JEV_GATE_TOKEN`, `JEV_GATE_DEADLINE`; questions in `questions.GATE_QUESTIONS` | Denies on a delete "yes", invalid input, settings, transport, server or reply; warns for unsettled delete, network and credential answers | Approve a command, call TypeSafe directly, use an environment proxy, or hold a TypeSafe key |
| `Dockerfile`, `image_tests/`, `tools/`, `.github/workflows/` | Build, test and publish the image and run the shared Python checks | The public image on GitHub's container registry, pinned by digest where it runs. The image build fetches the scanner with `tests/scanner_archive.py`, so `pin.py` stays the only place its version is named. `tools/publish_image.py` pushes the tested image from `main` and prints its digest | A failed check blocks the merge; a failed publish fails `main`'s run | Hold a secret beyond the publish job's own run token; call the live API; build the image it publishes |

The secret scan has five known limits. It cannot join a token split across array items. A database URI finding replaces the host and database name with the password. A provider key directly followed by `-` or `_` can be missed because those characters are part of its alphabet. A generic value may take a joined `.`, `/` or `:` into the replacement. A colour code inserted inside a secret can split it into two strings the scanner does not recognise.

## Rules every piece follows

- **The model is named in `pin.py` alone.** A request naming any other model is refused before it
  is sent, and a reply naming any other model is an error.
- **An error is never an answer.** A failed call, a refused request or an untrusted reply goes back
  as an error with its own status. Nothing falls back to another model, and nothing turns a failure
  into "no".
- **No answer leaves without its record.** The decisions log write comes before the reply.
- **The database enforces the log's rules too.** The runtime login can only read and add records,
  and fill in a record's decision once through the `record_decision` database function. It can
  never change or delete anything else, and a record's required fields are check constraints, so a
  bug in the code can't break them.
- **A record never holds text that wasn't scanned.** A refused record has no body, and neither has
  any record written before the secret scan finished. A refusal is recorded by its reasons alone.
- **Secrets stay out of the repository and the log.** The TypeSafe key and the database passwords
  reach the server through its environment, or a file its environment names, at start. The log
  keeps only the hash of each caller's token, and records that a secret was replaced, never its value.
- **Tests never call the live API.** They use recorded responses and local stand-ins. A live call
  is a separate, approved step.
- **Mutation testing runs in CI.** The repository is public, and CI checks mutation on each push.
