# Boundless patches

Base: upstream `rust-postgres/rust-postgres` tag `tokio-postgres-v0.7.19`, commit
`187fa1a7` (postgres-protocol 0.6.13, postgres-types 0.2.15; full upstream
history retained). Branch: `boundless`. The patches were written on
`tokio-postgres-v0.7.18` (`f1cb6ec0`) and moved onto 0.7.19 as one squashed
commit without conflicts; their earlier history stays reachable from
`boundless`. Line references to `f1cb6ec0` below describe that earlier base.

Boundless's PostgreSQL driver supplies a stream it has already dialed and
secured, answers every authentication request itself and exchanges extended- and
simple-protocol messages one request at a time. The library keeps framing,
message order and the connection's bookkeeping. Upstream behaviour of the
existing APIs is unchanged.

Removed entries: `raw::connect_raw_with` (the startup on the standard framed
wire) and `raw::connect_raw_frames` (one-frame I/O without the UTF8 encoding
check) had no Boundless caller. Their startup regressions in `tests/raw.rs`
drive `connect_raw_frames_utf8` and assert its answers: a NegotiateProtocolVersion
is reported on strict refusal by its raw version facts, a malformed ParameterStatus by
`InvalidParameterStatus`, a startup ErrorResponse by `Error::as_raw_db_error`,
and idle ParameterStatus as a raw event. The NegotiateProtocolVersion case
of `connect_raw_with` is covered by `one_frame_startup_keeps_the_raw_version_facts`.
Upstream's ordinary connection still builds the standard wire.

Changes:

- **Protocol 3.2 keys and negotiation** (postgres-protocol). `BackendKeyData`
  keeps the whole cancel key, 4 to 256 bytes, refusing any other length;
  `NegotiateProtocolVersion` accepts the specified minor or the packed
  version with major 3 sent by PostgreSQL. `startup_message_with_version` names the
  requested minor version and `cancel_request_with_key` sends the whole key.
  Regression: `backend_key_data_*`, `negotiate_protocol_version_*`,
  `startup_message_names_the_requested_minor_version`,
  `cancel_request_carries_the_whole_key`.
- **Checked ReadyForQuery status** (postgres-protocol). Upstream reads one
  byte of any value. Validate I, T or E in the backend message decoder used
  by startup and active frames. The typed InvalidReadyForQuery identifies
  the bad field without carrying raw bytes. Regression:
  `ready_for_query_accepts_only_transaction_status_bytes`.
- **Bounded backend messages.** `PostgresCodec` takes a maximum length and
  refuses a longer message from its header, before buffering its body, as a
  parse error whose cause is `MessageTooLarge`. A header the codec cannot read is
  a parse error too, not an I/O one. Upstream paths keep no maximum.
  Regression: `a_message_longer_than_the_maximum_is_refused_from_its_header`.
- **Caller-authenticated startup.** `raw::connect_raw_frames_utf8` starts a connection
  on a supplied, already secured stream: it sends the configured parameters
  after `client_encoding=UTF8`, with no user name derived from the operating
  system; passes every authentication request, AuthenticationOk included, to
  the caller’s `Authenticate` and frames its answer; rejects unsupported
  NegotiateProtocolVersion with its raw version facts
  (`Error::as_raw_protocol_version`); and returns the
  initial ReadyForQuery status, process ID, the whole cancel key, the parameters
  and the notices in order.
  What it keeps of them is bounded by `RawConfig::max_retained`: past it the
  startup fails with a parse error whose cause is `StartupTooLarge`. A failed
  startup returns `StartupFailure`: the error with the parameters and notices
  kept before it, never the cancel key.
  Regression: `startup_requests_the_minor_version_and_reports_the_whole_key`,
  `one_frame_startup_keeps_the_raw_version_facts`,
  `startup_notices_and_parameters_past_the_maximum_end_the_startup`,
  `a_failed_startup_keeps_what_it_read`.
- **Raw exchanges.** `Client::exchange` writes a request's initial messages and
  returns a `RawWriter` for what follows (CopyData, CopyDone, CopyFail, Sync),
  which holds the write side until dropped, and `RawResponses`, every backend
  message through ReadyForQuery, ErrorResponse included. NoticeResponse and
  ParameterStatus arriving while a raw exchange is in flight are among its
  responses. On an idle raw connection, both arrive as
  `AsyncMessage::Raw`. A raw connection keeps no parameter cache, so
  `Connection::parameter` is `None` and a server cannot grow it; upstream
  connections keep theirs. `Error::kind` names the failure kind and
  `DbError::parse` is public. Regression:
  `an_exchange_reads_its_notices_and_errors_in_order_and_holds_the_writer`.

Verification: the five `tokio-postgres --test raw` cases with a scripted
backend, and the upstream suites (`cargo test -p tokio-postgres -p postgres -p
postgres-protocol -p postgres-types --all-features`) against PostgreSQL 18.6
configured by `docker/sql_setup.sh`.

## Fixed constant-time utilities (#312)

Update the workspace lockfile's ctutils 0.4.2 to 0.4.4 for RUSTSEC-2026-0385,
the smallest fixed patch for mask generation and u128 comparisons. No wire,
authentication, raw-connection or parameter-cache behavior changes. Regression
coverage: the postgres, tokio-postgres, postgres-protocol and postgres-types
suites with all features, plus Boundless's complete PostgreSQL module.

## Startup ParameterStatus entry cap (driver plan W17c)

Reason: Boundless's driver plan v23, W17c and Rule 11. A raw startup keeps
each ParameterStatus in order and charged only its name and value bytes against
`RawConfig::max_retained` (4b86aa1 tokio-postgres/src/raw.rs:280-284), so a
server repeating ParameterStatus with an empty name and value grew the startup's
vector without bound while the byte count stayed zero. Upstream's
`connect_raw` keys parameters by name in a map with no count bound
(f1cb6ec0 tokio-postgres/src/connect_raw.rs:353-358); its paths are unchanged.

Change: `RawConfig::max_parameters`, set by the caller with no default, is the
most ParameterStatus messages a raw startup keeps. Each one counts as an entry
even when both strings are empty. The startup's retention owner (`Retained`)
holds the parameters and adds one only through `Retained::parameter`, which
parses borrowed name/value first, then checks occurrence count and retained bytes
before allocating either string or pushing. This preserves malformed-body error
precedence at an already full count. One past the
maximum ends the startup with a parse error whose cause is
`StartupTooManyParameters { count, maximum }`, and no partial `Startup` is
returned. No framing or allocation interface is added.

Regression: `empty_and_duplicate_startup_parameters_hit_count`
(`tokio-postgres --test raw`): three empty ParameterStatus messages under a
maximum of three are kept; a fourth ends the startup with
`StartupTooManyParameters { count: 4, maximum: 3 }`. Before the change the
four-entry startup succeeded and the test failed (exit 101).


### Reconciled W17c2 on the current pin

Source tip 96dcef1df88606e10255c76b5de27e51764df077 is based on
96ec0be1870a31607969de60c8824703fea273cf. The sole `Retained::parameter`
checkpoint parses borrowed fields before the occurrence and byte checks; only
then does it allocate/push. Upstream f1cb6ec0's ordinary parameter map replaces
same-name entries without a count bound; the pre-existing fork raw startup
retains every occurrence in order. Keep both existing behaviors, adding only
the caller-selected raw-startup cap and typed parse cause. No retry, early
successful Startup, authentication classification, framing, post-startup async
ParameterStatus or error-cleanup behavior changes. Malformed borrowed fields
retain their original UTF-8 parser cause even at a full count.

macOS Darwin 27.2.0 arm64 / Rust 1.97.0, all commands through build-slot:

| cargo arguments | Exit / result |
| --- | --- |
| test -p tokio-postgres --test raw --locked | 0; 7 scripted-backend tests |
| clippy -p tokio-postgres --lib --tests --locked -- -D warnings | 0 |
| fmt --all --check | 0 |

The new `malformed_startup_parameter_keeps_parse_precedence` fails (exit 101)
when count-before-parse is restored temporarily, and passes after restoration.
`empty_and_duplicate_startup_parameters_hit_count` accepts exactly N empty or
duplicate nonempty pairs and withholds ReadyForQuery before asserting Startup
is still pending; N+1 returns the original typed count/maximum. No server,
sleep, retry or partial successful Info is involved. This evidence-only commit
follows the tested source tip. No push or boundless-branch movement occurred.

## A failed startup keeps what it read (Boundless #452)

Reason: Boundless keeps what a provider returned on a failure (its rule
"Who owns what", ADR-0032). `connect_raw_with` kept each ParameterStatus and
NoticeResponse of the startup in `Retained` and `notices` and dropped both
at every error exit (44d6a78f `tokio-postgres/src/raw.rs:193-199`, `:241-249`,
`:283-294`), so a startup refused after the server's statuses and notices,
or cut off by EOF, lost them.

Upstream on this error path: `connect_raw::read_info` (f1cb6ec0
`tokio-postgres/src/connect_raw.rs:336-367`) collects parameters into a map
and pushes notices onto `StartupStream::delayed`; an ErrorResponse, EOF or
I/O error returns `Err` and drops both. Upstream's paths are unchanged.

Change: the raw startup (now `connect_raw_frames_utf8`) returns `Result<_, StartupFailure>`, where
`StartupFailure { error, parameters, notices }` carries the startup's own
error and what it kept before it, in order, within `max_retained` and
`max_parameters`. A message past a bound, or one that does not parse, is
not kept. BackendKeyData is not carried, so the cancel key does not leave a
failed startup. The body moved into `start`, whose `Retained` and notices
the wrapper owns; parsing, bounds, authentication and the successful
`Startup` are unchanged. No retry, close or timeout behaviour changes.

Regression: `a_failed_startup_keeps_what_it_read` (`tokio-postgres --test
raw`): two statuses and a notice, then FATAL 53300 or EOF; the failure keeps
both statuses and the notice in order with error kind `Db` or `Closed`.
`startup_notices_and_parameters_past_the_maximum_end_the_startup` also
asserts the notice within the maximum is kept and the parameter past it is
not. With the failure built with empty lists, both fail (exit 101); with the
change, all 8 pass.

## Retired socket/codec EOF rewrite

The batch-C socket-EOF and PostgresCodec::decode_eof changes are retired. The
public raw startup takes the stream supplied by Boundless. While the
connection is Active, every read requires backend message input; the native
poll_read returns without reading after local Terminate changes that state.
There is no EOF-delimited backend message. The codec emits buffered complete
messages before another read. Boundless wraps only this ordinary startup/main
connection with network::failure::required_input, preserving a real zero read
as I/O UnexpectedEof before the codec or Reader collapses it to Other/Closed.
CancelRequest's separately opened socket keeps its own EOF completion contract.

Current upstream poll_read maps response None to Closed and inherits default
codec EOF handling. Those paths and this fork's raw Reader are restored. No
Closed or Other error is relabelled by Boundless; only the supplied input's
actual zero read becomes an I/O error. ReadyForQuery, FATAL/PANIC, buffered
statuses/notices, malformed frames, Terminate and native request-channel Closed
keep their existing processing and failure scope.

Regressions: Boundless
protocols::postgresql::tests::a_server_ending_the_connection_delivers_nothing_as_complete
covers startup, unanswered query and partial row, with accepted-prefix/FATAL and
CancelRequest controls in that module. network::failure's required-input adapter
test checks nonempty versus zero-capacity reads once. Earlier native-change
evidence at d5e0bbc0802725893a1f47b14eaa171f1b739532 passed on macOS arm64; the
Boundless-only replacement is verified by the rebased integration run.

## One-frame PostgreSQL I/O and native startup bounds

Boundless uses `raw::connect_raw_frames_utf8` for its authenticated
supplied stream. The fork checks the selected size against the five-byte header before
allocating one frame. The live response gate leaves the peer unread until
there is queue room. A progress-observed exchange requests 32 slots and the
single sender adds one. Idle errors and refused startup version negotiation leave the
library in their raw forms, so optional host projection cannot replace a
known protocol failure. `RawResponses::next_with_len` reports the complete
frame size and `Message::retains_frame` identifies views that keep it alive.
Boundless can fund actual backing it subsequently retains.

This replaces `connect_raw_budgeted` and its `Budget` and `FrameCharge`
callbacks. The earlier checks could refuse legal frames or startup metadata
against their caller's account after admission. The fork now owns the raw
frame, startup buffers, and response queue inside their size and count
limits. The raw startup notice collector also checks parsed slots before
each push. Its limit derives from the selected retained-byte bound, with
one lazy slot for a first notice whose fields fit at a small setting. The
field-weight and ParameterStatus occurrence checks keep their own facts.
The new slot refusal returns `StartupTooLarge` with the actual slot-byte
limit and attempted size. The startup parameter encoding checks its signed
length before allocation. The supplied authentication callback still supplies
its own response backing.

Upstream uses [Framed for grouped reads and buffered
writes](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/codec.rs)
and [collects startup parameters and delayed
notices](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/connect_raw.rs#L310-L367).
Its connection returns idle database errors and owns ordering through its
ordinary response queue. The raw fork path preserves the existing separate
write offset, final-flush proof, partial-frame EOF and stopped-writer
behavior. Closing still disposes of that write and the original reader.
The fork starts no replacement send, retry or cleanup. The raw frame parser
continues to preserve the protocol 3.0 and 3.2 cancel key lengths.

Qualification on Linux with Rust 1.97.0 and nextest 0.9.151, source commit
`a93fad56513472040882f8fe44fc3ea17a635592`, pool run
`rt-94f2215ef8364acfae2feedbf622da14`:

| Scope | Result |
| --- | --- |
| tokio-postgres raw integration | 11 passed, including header-first refusal, raw version, notice slot compatibility and refusal facts, and delivered frame size and original write/flush progress |
| postgres-protocol library | 34 passed, including backend length and protocol 3.2 key and negotiation |
| tokio-postgres and postgres-protocol strict Clippy | Passed on a standalone fork checkout |
| Workspace formatting | Passed |

## Qualify raw ReadyForQuery and guard the UTF-8 session

The raw PostgreSQL worker can defer its sole Sync until after a checked SQL
result or COPY termination. An early ReadyForQuery can otherwise pop that
request's native route before any transport write commits the synchronization.
`Client::exchange_checked` carries the boundary in the original WriteProgress
and the raw reader latches its proof when it first reads the Ready type byte.
The writer stays paused while an ineligible marker completes bounded parsing.
Only an eligible, checked frame can settle the route. Upstream sends Sync with
extended queries and has no caller-controlled raw writer or deferred boundary.

The supplied-stream startup and active/idle parser share an opt-in UTF8 guard.
A valid incompatible client_encoding status fails before it is routed or more
SQL is written. The typed cause exposes the checked peer value separately from
its fixed error string. Existing raw and ordinary upstream callers retain their
encoding policy. Upstream keeps startup statuses and updates connection state
without this caller-specific refusal.

The raw scripted tests cover a Ready type byte before a newly runnable Sync,
and incompatible startup and idle settings before queued SQL.

Qualification on Windows with Rust 1.97.0. Nextest compiled the fork from `c114947` and passed 52 PostgreSQL protocol and raw-transport tests (pool `rt-aa68ab0517eb4accae518a8ec8fe6950`). Standalone strict Clippy passed for the raw standalone build with default features disabled. The ReadyForQuery status-byte regression ran in the same suite.

## Selecting protocol 3.0 during a raw 3.2 startup

Boundless `src/protocols/postgresql/connect.rs` requests 3.2 when the Program
omits a version. Upstream starts at 3.0. The raw entry previously ended on
every negotiation message, so an older server's valid 3.0 offer stopped
authentication. With `negotiate_3_0` enabled, take one option-free offer of
3.0 before authentication and continue on the same stream. Keep the selected
minor on success and failure. Exact requests and unsupported offers retain
the original version error. A duplicate or late negotiation is unexpected.
A negative option count cannot establish an empty list. The raw startup
reader enforces a four-byte key at 3.0 before the driver can use it to
cancel. The shared parser still bounds keys at 4–256 bytes. No extra startup,
password replay, retry, timeout or shutdown change.

Regression tests include
`optional_minor_continues_one_startup_and_uses_the_selected_key_format`,
`one_frame_startup_keeps_the_raw_version_facts` and
`startup_requests_the_minor_version_and_reports_the_whole_key`.

## Startup transaction state

Upstream connect_raw discards the initial ReadyForQuery status.
Boundless src/protocols/postgresql/mod.rs seeds the session reservation
from raw::Startup so transaction.rs can refuse a managed BEGIN while the
server reports an existing or failed transaction. The raw reader returns
the status already checked by the decoder. Startup errors and cleanup
are unchanged. The scripted test
`startup_requests_the_minor_version_and_reports_the_whole_key` checks
that the initial T reaches the caller.

## Internal diagnostic fields

Boundless PostgreSQL Report::of and projection_bytes need the internal query
even without a cursor, and both internal fields when the original position
wins. Startup notices already arrive as DbError. Its internal_query and
internal_position accessors expose these fields without duplicating query
text. Upstream position selection and parse errors stay unchanged.
The raw test internal_diagnostics_are_independent_of_the_selected_cursor
covers a standalone query, both positions and the internal cursor alone.
