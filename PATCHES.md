# Boundless patches

Base: upstream `rust-postgres/rust-postgres` tag `tokio-postgres-v0.7.18`, commit
`f1cb6ec0d5766b136cbd68f3010d64142a5daa66` (postgres-protocol 0.6.12,
postgres-types 0.2.14; full upstream history retained). Branch: `boundless`.

Boundless's PostgreSQL driver supplies a stream it has already dialed and
secured, answers every authentication request itself and exchanges extended- and
simple-protocol messages one request at a time. The library keeps framing,
message order and the connection's bookkeeping. Upstream behaviour of the
existing APIs is unchanged.

Changes:

- **Protocol 3.2 keys and negotiation** (postgres-protocol). `BackendKeyData`
  keeps the whole cancel key, 4 to 256 bytes, refusing any other length;
  `NegotiateProtocolVersion` is parsed, its version read whole, the major in the
  high 16 bits, as servers send it (PostgreSQL 14 sends 3.0) and libpq reads it,
  and a major other than 3 refused; `startup_message_with_version` names the
  requested minor version and `cancel_request_with_key` sends the whole key.
  Regression: `backend_key_data_*`, `negotiate_protocol_version_*`,
  `startup_message_names_the_requested_minor_version`,
  `cancel_request_carries_the_whole_key`.
- **Bounded backend messages.** `PostgresCodec` takes a maximum length and
  refuses a longer message from its header, before buffering its body, as a
  parse error whose cause is `MessageTooLarge`. A header the codec cannot read is
  a parse error too, not an I/O one. Upstream paths keep no maximum.
  Regression: `a_message_longer_than_the_maximum_is_refused_from_its_header`.
- **Caller-authenticated startup.** `raw::connect_raw_with` starts a connection
  on a supplied, already secured stream: it sends the configured parameters
  after `client_encoding=UTF8`, with no user name derived from the operating
  system; passes every authentication request, AuthenticationOk included, to
  the caller's `Authenticate` and frames its answer; ends at
  NegotiateProtocolVersion with `ProtocolVersionUnsupported`; and returns the
  process ID, the whole cancel key, the parameters and the notices in order.
  What it keeps of them is bounded by `RawConfig::max_retained`: past it the
  startup fails with a parse error whose cause is `StartupTooLarge`. A failed
  startup returns `StartupFailure`: the error with the parameters and notices
  kept before it, never the cancel key.
  Regression: `startup_requests_the_minor_version_and_reports_the_whole_key`,
  `negotiate_protocol_version_ends_the_startup`,
  `startup_notices_and_parameters_past_the_maximum_end_the_startup`,
  `a_failed_startup_keeps_what_it_read`.
- **Raw exchanges.** `Client::exchange` writes a request's initial messages and
  returns a `RawWriter` for what follows (CopyData, CopyDone, CopyFail, Sync),
  which holds the write side until dropped, and `RawResponses`, every backend
  message through ReadyForQuery, ErrorResponse included. NoticeResponse and
  ParameterStatus arriving while a raw exchange is in flight are among its
  responses; otherwise they are `AsyncMessage::Notice` and the new
  `AsyncMessage::Parameter`. A raw connection keeps no parameter cache, so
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

Change: `connect_raw_with` returns `Result<_, StartupFailure>`, where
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
public connect_raw_with API takes the stream supplied by Boundless. While the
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
### Fund raw PostgreSQL framing before allocation

Boundless's PostgreSQL factory uses `raw::connect_raw_budgeted`. The raw
reader reads the fixed header, checks the existing message limit, then asks
its caller for the actual frame backing before reading the body. Views of a
frame share the same allocation owner. Raw frontend bytes move to the writer
without the copy into `Framed`'s encoder buffer. Actual transport progress
keeps the original exchange identity through retirement. Startup metadata
reserves its own backing before retention.

Upstream reads and writes through `Framed`, grows its read backing on demand
and puts outbound values into an encoder buffer. The ordinary upstream entry
keeps those behaviors. The additional raw entry disposes of the existing
writer if the application closes the connection. It does not send a replacement
write or start retry or cleanup policy. Boundless covers the allocation,
original COPY write, refusal and first end in its scripted peer tests.

#### Checked framing and shared frame views

Upstream's Framed read reserve grows the aggregate input buffer before
the PostgreSQL codec can check its contents. The budgeted raw reader uses
the same header validation and reads just the admitted frame. A leased
Bytes owner extends the charge through the last native or retained view.
Standard connect and decoding keep Framed. The Boundless regression cases
are `full_native_queue_leaves_the_next_terminal_frame_unread` and
`funded_fatal_frame_keeps_peer_end_when_full_projection_cannot_fit`.
`native_last_owner_keeps_block` checks that a DataRow view retains the
frame debit after the client, connection and response receiver are gone.
[Upstream codec](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/codec.rs#L50-L93).

#### Direct frontend writes

Upstream's encoder copies native frontend bytes into Framed's own output
buffer. The checked path writes the funded Bytes in order. A partial write
advances only its own offset. The original final flush proves COPY sent.
Disposal stops that write without substituting another request or flush.
`dispatched_copy_is_not_retried_after_retained_data_refusal` covers the
flushed branch. `readable_idle_fatal_prevents_queued_sql_from_reaching_peer`
covers a queued request that an already readable server error stops.
[Upstream encoder](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/codec.rs#L38-L46).

#### Native terminal and queue custody

Upstream returns an idle DbError before polling writes, and delivers groups
of buffered responses to a channel with one parameter slot and one slot
for the sender. The checked path returns the funded idle ErrorResponse at
that same terminal return, and sizes its single-frame FIFO at 32 parameter
slots plus one for its sender. The consumer can own one further frame.
The response sender must have room before the next read begins. That
removes the complete pending-frame owner on this path, so dropping the
connection can discard only a partial frame. An async event can wait
behind the same backpressure. Tests are
`readable_idle_fatal_prevents_queued_sql_from_reaching_peer`,
`full_native_queue_leaves_the_next_terminal_frame_unread`,
`description_refused_after_eof_selects_one_typed_cause` and the existing
`native_eof_classifies_a_full_reply_before_publishing`.
Boundless's `postgresql::exchange::Session::handle` is the single production
caller of the progress-observed entry.
When Boundless retires a session for memory, its driver keeps the COPY
terminator's flush proof with a selected active FATAL. A classified idle
FATAL still belongs to the physical session when a preceding Reply's
projection refuses. The finite remainder supplies terminal control. The
driver may discard ordinary results until their owning answer or Reply
accepts them. A released Reply can drain already funded frames without
allocating presentation items. These policies use the existing raw frames
and flush observer and require no additional fork mechanism.
Driver regressions are `active_fatal_keeps_the_copy_terminator_flush_proof`
and `an_owed_row_can_refuse_after_the_classified_idle_peer_end`.
`committed_completion_precedes_the_capacity_tail` and
`a_released_reply_drains_funded_rows_without_buying_a_projection` cover
the driver's acceptance and drain owners.
[Upstream connection](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/connection.rs#L128-L156) ·
[Upstream channel](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/client.rs#L89-L101).

#### Startup admission

Upstream encodes startup and authentication into its startup buffer and
collects notices and parameters when they are read. Budgeted startup
admits its outbound encoding and copied metadata before allocation.
The Boundless opening counts one connection slot and holds the bounded login
allowance for the callback input, output and SCRAM engine. An outstanding
blocking step keeps the allowance through engine disposal after cancellation.
The fork admits its independent encoded frame before copying the callback
token. Boundless exercises the counted opening in
`one_slot_carries_the_opening_and_its_established_socket`, cancellation in
`postgres_native_password_keeps_its_original_late_step_origin`, and the wire
caps in `scram_input_and_output_envelopes_keep_their_own_limits`. The real
peer case `a_real_server_checks_login_envelopes_with_stock_and_imported_verifiers`
checks startup with stock and imported verifiers.
Startup owns the copied cancel key until handoff to the caller's fixed
session provision. A funded ErrorResponse leaves startup as a terminal
frame, so refusal of its optional decoded report cannot replace the
server's known rejection. Standard startup still produces DbError.
`startup_keeps_authentication_rejection_when_report_projection_refuses`
and the real PostgreSQL authentication/SCRAM cases qualify this boundary.
[Upstream startup](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/connect_raw.rs#L119-L168) ·
[Upstream retention](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/connect_raw.rs#L310-L342).

#### Qualification

Boundless `5b96479f2` with fork runtime revision `dee2fab` passed the named
regressions in the Windows module run `rt-663f8616294a4e3eb0d983fa6edd21f4`.
The Linux real-peer run `rt-cb5f8eb633b343c998b17cec3f1cd57d` passed 141 cases
each for PostgreSQL 18.6 and 16.15, including the idle terminal, bounded queue,
last frame view, dispatched COPY, and startup admission cases above.
The Linux fork Clippy run `rt-56f7c61c11c44089bed65a9fc831b9d9` passed.
The COPY regression covers the final flush and absence of a replay. A partial
TLS write followed by refusal was outside these fixtures.


### Keep the funded NegotiateProtocolVersion frame

The budgeted raw path validated the startup options, then reserved a second
allocation for a vector of owned strings. Even an empty lower-version response
could lose its version failure to a local admission refusal. Pass the existing
`NegotiateProtocolVersionBody` to the error, with its minor version and the
validated option count and text size. It retains the shared frame until the
caller has classified the failure and attempted its optional projection.
`connect_raw_with` still returns its owned `ProtocolVersionUnsupported`.

Upstream's ordinary startup takes an unexpected backend message as
`unexpected_message` at the authentication choice. It has neither a
caller-funded frame nor this raw negotiation error. [Upstream authentication](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/connect_raw.rs).
The fork's role remains framing and borrowed validation. Boundless chooses
the version or protocol refusal and funds the user-facing option evidence.

Regression: `a_funded_version_frame_can_end_startup_with_no_projection_room`
covers empty and nonempty lists at the fork's raw boundary. Boundless
`version_refusal_survives_optional_projection_pressure` observes the typed
selection with omitted evidence and the separate unadmitted-frame failure.


### Move the callback's authentication response to the raw writer

The raw callbacks pass response backing as `Bytes`. Boundless can therefore
move its capped zeroizing password or SCRAM token to the encoder and keep the
same owner while that backing is needed. The raw writer sizes and admits its
independent encoded frame as before. Upstream `connect_raw::authenticate`
constructs and encodes answers itself and has no callback token to hand off.
[Upstream authentication](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/connect_raw.rs).
The raw startup regression still checks its MD5 callback response on the wire.
Boundless's cleartext and SCRAM peer cases check admitted complete frames and
refusals before any partial response.
