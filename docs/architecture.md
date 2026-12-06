# Architecture

Status: native-parity candidate under integration; its full engineering
gates, paired-process proof and final independent reviews remain pending. Historical
MVP acceptance is recorded separately in [verification](verification.md).

See the maintained [component and operation-safety diagrams](../diagrams/README.md).

## Owners and invariant

| Owner | Writes | Readers | Invariant |
| --- | --- | --- | --- |
| Gateway registry | Enrollment, credentials, grants, routing correlations and reservations | MCP handlers, device transport, local admin | One durable request identity; no blind replay or authority inferred from a timeout |
| SDK local profile / connector configuration | Access mode/revision, approved workspace paths/revisions, connection credentials and legacy alias pins | Embedded connector and public Native CLI wrapper | Committed access guards cwd/execution Start and filesystem/selector output; new profiles default unrestricted, old profiles preserve prior restriction; historical task identity and task authority remain independent of profile policy edits |
| Delegate | Filesystem selection/reads, provider support/defaults/validation, admission/refusal, tasks, supervision, cancellation and accepted results | Connector through versioned public interfaces | One execution authority; held directory custody through process start; accepted outcome and closure differ from transport success |
| Identity provider | User authentication and access tokens | Gateway verifier | Principal comes from validated issuer/subject, never tool arguments or OAuth client ID |
| Observability Recorder | Private audit attempts and fixed aggregate counters | Protected local admin and operator | Observations cannot authorize, settle reservations or replace Native outcomes |

The dependency direction is transport/UI -> orchestration -> pure policy/data.
SQLite and network/clock/process access stay behind their owners. Cached task
observations carry freshness and never replace Delegate authority.

Accepted results and execution closure are separate facts. Delegate can publish
an outcome before its worker's native Wait. Gateway may return verified accepted
bytes while retaining the operation reservation. Only canonical execution-closure
proof, a fresh matching owner-confirmed termination, durable permanent refusal,
or definitely-unsent expiry releases capacity. Publication and generic
`liveness=ended` never substitute for that proof. This follows Delegate's existing
[publication-before-Wait regression](https://github.com/hishamkaram/delegation-layer/blob/0eed5e28288628490c6fb0297616f4d64d4584c9/internal/taskdir/readonly_completion_race_test.go#L38).

CLI project tokens contain encoded local directory identity. They stay inside
the connector. Wire and registry context guards use `ctx1_` plus SHA-256 of the
locally pinned CLI token; the adapter verifies and normalizes public receipts.
MCP output preserves requested file paths/bytes, byte cwd and Native user facts;
it excludes connector-local CLI guard tokens and Origin bindings. Paths and
content are response data, never diagnostic or metric labels.

## Connectivity and identity

One Gateway process serves HTTPS MCP/enrollment and a separate device-certificate
WSS listener. Devices need outbound connectivity only. User OAuth and device
certificates have independent trust and revocation paths. Auth0 is the first
documented reference issuer; live interoperability must be demonstrated.

The server composition owns TLS and exact public Host/Origin validation before
authentication. The MCP SDK's additional loopback-host heuristic is disabled:
the supported reverse proxy connects over loopback while preserving that public
Host. The existing composition guard remains mandatory for the MCP adapter.
The transport supports protocol versions `2026-07-28`, `2025-11-25` and
`2025-06-18`. It admits one JSON-RPC message per authenticated HTTP request.
Arrays sent as `application/json` receive HTTP 400 before SDK dispatch. Older batch-requiring versions
are excluded. JSON request bodies are bounded to 1 MiB, including whitespace.
This keeps one HTTP rate/concurrency admission from fanning out into a batch of
tool executions. The SDK still owns message parsing and version negotiation.
Gateway and SDK each buffer the bounded body. Operators should allow roughly
256 MiB plus allocation overhead for both copies at the maximum 128 concurrent
requests; normal request bodies consume less.

Connector configuration pins the HTTPS/WSS server authority in `trust_ca_file`
and the issued device-certificate authority in `device_ca_file`. Both files are
operator-owned CA bundles. Device credential validation never expands server
trust. Omitting `device_ca_file` preserves existing configurations that use the
same authority for both roles. Enrollment, stored credentials, renewal and
reconnect use the device authority for client-certificate validation.

Device IDs are stable opaque identities; names may collide. Online presence
requires the completed authenticated wire handshake, including routing and
capability exchange, and a session that is not closing. Transport's existing
handshake-completion signal is authoritative; registering a candidate session
alone does not make it online. Online still does not establish Delegate
compatibility or provider authentication. Every operation requires current Registry authority. New work also requires the connector's current local access policy. Legacy devices use explicit project grants;
owned devices use their current owner policy. Explicit device and project selection never
silently falls back.

Provider authentication currently remains `unknown` in connector capability
reports. A compatible, authorized route can therefore report execution readiness
`unknown`; it must not be presented as a successful login. A separately authorized
provider task supplies its own dated execution evidence.

On macOS, the caller's execution context can differ between SSH and a GUI login.
Native owns explicit same-root maintenance and its finite GUI upgrade adapter;
Gateway neither relocates the supervisor nor performs provider login. Accepted
Native Gateway upgrades use that adapter before profile locking, preserving PATH
from the validated managed service definition. The normal connector remains
owned by launchd and has no maintenance authority. The earlier temporary GUI
operator bridge was test setup outside the Gateway protocol. See the
[dated service proof and remaining limits](verification.md#november-13-office-runtime-and-service-checkpoint).

Transport owns each outbound write and its completion signal. A completed
reservation response waits for both the peer reply and the originating writer
to finish, including its cancellation cleanup. Otherwise a caller cancelling
its completed request could close a WebSocket still finishing that write.
Observer cancellation remains bounded and does not assume the writer stopped.
Session teardown retains its existing precedence: it can discard an unconsumed
reply and return an offline error. These are connection-lifetime rules, not task
outcome or execution-closure evidence.

## Native-connect ownership and workspace routing

The default user path is Native's embedded Gateway client and user service,
not a separately installed connector. The SDK profile owner persists access,
workspace approvals and legacy project pins; Native wrappers call that owner and
Native owns its service lifecycle. Gateway remains the authorization and
routing authority, and Delegate remains the sole task authority. The standalone
connector path remains available for legacy configurations. See
[Native connect](native-connect.md) for OAuth device login, headless approval,
private one-device-token bootstrap and platform service prerequisites. Those
Native service behaviors are a separate implementation/acceptance boundary.

Gateway's optional `device_login` composition publishes a bounded public
descriptor and authenticated self-enrollment/owner-revocation endpoints.
Self-enrollment requires a verified `device:enroll` scope and an enabled private
Registry owner policy; replacement also requires `device:manage` and the exact
prior credential generation. The durable enrollment request binds owner, CSR,
key and selection. A token or successful login alone never creates eligibility.
Legacy devices are not adopted by login or migration. Owner policy changes apply
live without materializing per-project grants. Revocation commits authorization
first; socket cleanup cannot undo it or prove Native task termination.
See [ownership](../internal/registry/ownership.go),
[self-enrollment](../internal/registry/self_enrollment.go) and
[server composition](../internal/server/selfservice.go).

### Legacy alias compatibility

Registry schema 9 added durable project-resolution requests and references from
owned project routes to the first accepted pin. The connector's local profile
remains authoritative for local workspace approvals and project bindings. Native
owns their canonical-path semantics. A replacement at the same approved path
is valid; root, credential and process identities remain independently guarded.
Wire v2 advertises at most 100
workspaces and a dated pin-budget observation, not the retained project list.
`resolve_project` uses an explicit device, workspace, relative directory and
saved request ID. It starts no task and scans no filesystem tree. Same-ID replay
returns the original binding; a changed selector conflicts. Gateway can advance
admission-namespace initialization on an already observed Native root through a
narrowly bound owned-root port before first resolution; every transaction rechecks
current ownership, regular credential and connection. This is not fleet-restore authority.
See [resolution orchestration](../internal/gateway/workspaces/resolve.go) and
[owned-root checks](../internal/registry/owned_root.go).

Each project handle has fresh targeted capabilities for `get_capabilities`,
preparation and dispatch; periodic metadata never grows with historical pins.
The local approval lock covers reloading the current workspace revision through CLI Start,
then releases before Wait. Removed workspaces retain saved task identity for
authorized observation/cancel/result controls. In restricted mode, existing-only
recovery also requires the enabled matching approval through Native Start.
Current unrestricted access permits that historical cwd while preserving its
frozen Native constraint. A removed approval never authorizes a new selection
or admission. There is no automatic repin, eviction or device fallback.
The local retained-pin limits are 1,024 records including tombstones and four
MiB of encoded pin data. Gateway also caps durable resolution requests per
device at 1,024. Budget reports are dated observations, never reserved capacity.
See [wire contracts](../internal/protocol/workspace.go),
[targeted inspection](../internal/gateway/workspaces/inspect.go) and
[local owner boundary](../internal/connector/workspace_contract.go).

### Directory discovery and operation-owned selection

The unrestricted flow uses a typed `device-filesystem` selector with an exact
absolute path and current access revision. `workspaces` mode retains approved
and automatic temporary scopes. Both use `list_directory`, `read_file` and
`inspect_git`, then `get_capabilities` for the selected cwd.
Native alone reads the filesystem through rooted descriptors. A Git candidate
is structural evidence, not validated repository identity. Hidden and non-UTF-8
names are carried losslessly; requested bytes are not filtered or redacted.
Directory pages and file versions are live optimistic observations, not snapshots.

Whole OS temporary scopes are automatic: Linux `/tmp`; macOS native per-user
temp and shared `/private/tmp`, canonicalized and deduplicated. The connector
obtains these roots from Native, never a remote caller's environment or an
absolute path. File tools require both task dispatch and read scopes in the token
and current owner policy, with connection/root/credential rechecks before output.
Reads do not initialize an admission namespace or allocate project/task records.

`list_models` explicitly runs bounded Native discovery, preserving project
configuration and Native process custody. `get_capabilities` does not trigger it.
Catalogs are dated advice and paginated by content-bound cursors; they never
veto a task option. Missing executable features produce an upgrade error.

The SDK profile lock covers the committed access check through actual CLI Start,
then releases before Wait. A final check/lease covers the bounded ReplyControl
handoff. Every later page/fresh execution rechecks policy; sent-task observation,
collection and cancellation keep immutable guards without requiring the cwd to
exist. OAuth/device/grant checks precede public output. This does not retract
bytes already handed to the network.

New profile schema 4 defaults filesystem/cwd access to unrestricted. Legacy
migration preserves `workspaces` until explicit adoption. Separately, Native
options version 2 names `gateway-v2`: Native defaults an omitted permission to
unrestricted while preserving explicit choices and old request meaning. Native
owns provider support and refuses unsupported permissions before launch. Local
CLI defaults stay read-only; access mode never claims an OS sandbox.

Schema 10 removes saved duplicate execution ceilings only through explicit
migration acceptance. New preparation owns its selector and original Native
option omissions, keyed by principal/device/client request ID. Lookup precedes
filesystem reads, connectivity and random ID allocation. Permanent operation
history is disk-backed; the live draft and retained-body limits protect current
resources, not lifetime task counts. Legacy frozen operations and old alias
controls retain their prior digest format.

Compact Native intent commits original request identity without duplicating
execution-option authority. Registry-loss import restores the original key and
correlation; a discarded request body never authorizes fresh admission.
Gateway continuation prepares one successor tied to the exact predecessor and
same Native context, then uses Native's guarded continuation command. Fresh routes
require the corresponding executable features and immutable binding; browsing
and historical controls have independent checks. Integrated process and live
acceptance remain release gates. See [the binding and continuation contracts](contracts.md#compact-intent-and-registry-loss-recovery).

### Native reads and observations

Typed root-guarded task reads cover local and attributed history, immutable
requests/effective configuration, status, events, logs and results. A local task
reference grants no mutation authority, and known attributed IDs retain their
original operation authorization. A closed native-read catalog calls passive
Native owners for context, workspace/checkpoint, team, schedule and provider
metadata. No generic CLI command, private-state traversal or task adoption is
introduced.

Current Native observations separate queue facts, historical provider activity,
interaction, admission, accepted outcome, stop intent and closure. They preserve
Native permission/default provenance without recomputing it. Send confirmation
requires Native admission; repeat confirmation cannot dispatch again. Refresh
errors include safe cause/action/retry metadata and may carry an authorized dated
stale observation inside the error. A task failure is successful observation data;
a disconnected device is not evidence that the task failed or closed.

V3 carries new typed reads/facts/errors while v1/v2 retain their closed schemas.
Full reads follow cursor/offset/version checks to EOF; 64 KiB is a transfer page.
Large metadata has separate body/frame and queue/ingress limits, with existing
transport owners accounting capacity before buffer growth. See the
[resource bounds](contracts.md#limits-and-errors) for units, aggregate limits and
memory categories outside those encoded-byte quotas.

## Admission and recovery

Registry creation is explicit: `gateway init --database ABS` creates a new private
database and generates its Gateway identity and credential epoch. Serving opens
an existing database and requires its expected Gateway identity; missing or
incomplete storage never silently becomes a fresh instance. `gateway identity
--database ABS` reads only the persisted identity while the instance is stopped.

Registering a project binds its alias and exact context guards. It cannot choose
an admission generation or make a root execution-ready. Registry owns eligibility
once per device/root, shared by its aliases. Initializing a new Gateway admission
namespace on an observed Native root records a durable session and generation
before sending an expected-absent Delegate barrier. Complete canonical inventory, approval and guarded reopen must finish
before admission opens. Adding a root does not reset fleet credentials or grants.

An interrupted initialization resumes its recorded phase and identity. An
unexpected existing namespace requires explicit recovery; it is never adopted.
Administrative abandonment retains evidence and reservations and requires an
explicit fleet restore. Queued barrier and reopen sends revalidate the active
session and exact durable plan before writing. An already-sent conflicting
barrier can require a fresh explicit restore after a routing census or drain;
there is no automatic rebase or replacement task submission.
See [operator recovery and its availability limits](recovery.md).

Preparation freezes the brief, selected provider/model/effort/permissions/budget,
context guards and random operation/task identities. New preparations require
an explicit positive budget duration or `unlimited`; historical request replay
precedes this validation. Unlimited requires Native's `execution-budget-v1`
capability at preparation and again before a new connector admission. Gateway
adds no independent execution ceiling. Preparation launches nothing.
The versioned request digest binds these immutable fields and the brief's SHA-256;
restored attribution can verify the digest without recovering brief plaintext.
Confirmation checks the encoded frame before persisting possible-send, then
sends to the selected connected device. An uncertain response never permits a
replacement identity or blind redispatch.

Delegate's public boundary provides passive resolution, explicitly authorized
existing-only recovery and durable refusal serialized against creation. Partial
creation needs canonical no-launch proof; unattributed recovery is operator-only.
No refusal is a claim of zero helper cost or completed cleanup.

Gateway restart resolves correlations without launching them again. Snapshot
restore resets credentials/grants and reserves all capacity until each prior
destination applies a new Delegate admission-generation barrier and returns a
complete canonical inventory. Stale preparation loses before writing fragments.
Initial reopening revalidates inventory under exclusive maintenance ownership;
an already-open retry uses its committed membership receipt. Missing
rosters, evidence or devices keep restore blocked; revocation never frees unknown
execution capacity.

## Privacy and deployment

Gateway processes plaintext in memory. Draft storage is sensitive and bounded;
results are not persisted by Gateway. Operators must protect storage/backups.
Audit uses an explicit metadata allowlist, not redaction of arbitrary native
output. No external telemetry is required. The local admin socket is not a
public administration API.

Routing observations contain only a closed control class, verified actor kind,
authorization decisions, a transport observation, duration and encoded frame
lengths. Principal, operation and device/project correlation come from successful
authorized Registry results. Failed lookups omit stored identity and destination;
invalid tool arguments never establish a grant decision. Preparation success is
recorded only after its transaction returns without error. Queued guard decisions
are sampled atomically because the observer may leave before the writer runs.
Administrative recovery uses the same contract with `local_admin` actor kind.
Qualified later preparation and dispatch policy failures emit a separate
principal-only denial observation, preserving the earlier control observation.
The Adapter records returned denials once at the public handler boundary for
`list_devices`, `list_projects`, `get_capabilities` and `list_operations`. These
rows retain only the authenticated principal and denial category; they identify
neither the inventory tool nor a target or wire-control class. Routed task tools
retain Gateway-owned observations. Expected hidden-project filtering emits no
denial; mixed operational failures propagate rather than becoming successful
filtering. Returned operational errors require a qualified sole cause before mapping to
timeout, invalid-input, size-limit or public policy/provider categories. A mixed
joined operational error maps to non-retryable `internal_error`, including a
known sentinel joined with a storage or release failure. Independent request
validation and the actual token-expiry/cancellation gates retain their priority;
an error graph cannot fabricate those gates. See the
[tool boundary](../internal/mcpadapter/tool.go).

A remote control failure joined with a release failure can therefore become a
non-retryable `internal_error`. Keep the existing operation handle and explicitly
resolve or inspect it; that error never authorizes a replacement task identity.

A supplemented failure can emit both its earlier control observation and a
principal-only denial. Event counters count observations, not unique requests.
An authorized alias missing from the device's advertisement is a concealed
`denied_or_missing` observation, without asserting a known policy violation.

`control_observation_duration_ns` measures the caller's monotonic observation
interval through finite reservation release and immediate typed acceptance,
before its own audit persistence. The audit `at` field is the append timestamp.
It is neither provider runtime nor network latency. `request_frame_bytes` is the
exact reserved application-frame length; published, unsettled work remains
`attempted_unknown`, even before the writer starts. `not_sent` requires a
prepublication or confirmed unsent disposition. `write_completed` means the local WebSocket write returned
success, without proving peer delivery. A known `response_frame_bytes` survives
buffer disposal and counts the validated, correlated application frame. These
lengths exclude WebSocket/TLS/TCP overhead. A received reply followed by a binding,
immediate-consumer storage or release failure remains `control_unknown` with
`reply_received` transport metadata. `control_unknown` also covers a failed
immediate control acceptance; its transport field preserves known delivery facts.
`reply_invalid` means no accepted Gateway reply projection, including local
settlement/observation failure after a validated lower-level frame. No audit code
establishes Native task success or closure. Administrative controls finish after
their immediate typed consumer; subsequent multi-step initialization or restore
decisions keep their own Registry authority and do not relabel an earlier remote
control. Cancellation records its fence and cancel exchanges separately.

Connection events distinguish verified handshake completion, failed registration
or handshake, and joined session shutdown. They retain an available verified
credential identity and generation, never certificate/key bytes or raw errors.
Reconnects produce a new established generation. These application events do not
count TCP/TLS failures rejected before the device HTTP handler. Successful device
revocation commands, including idempotent repeats, record `credential_revoked`.

`gateway_device_reconnections_total` counts successful repeat-generation
establishments: validated `device_connected` observations whose existing durable
Registry connection counter exceeds one. An earlier allocation may have failed
its handshake, so this does not claim a prior successful connection. The counter
uses no per-device history in Metrics and remains meaningful across Gateway boots;
the exported aggregate itself starts at zero in each process.

Protected metrics use fixed event/class/transport labels and observation duration
and frame-length totals. Current gauges are sampled from their existing owners:
active devices/WSS connections are fully handshaken, non-closing Hub sessions;
registered devices are nonrevoked Registry registrations; authorized devices have
at least one configured grant to a nonrevoked principal. Configured grant coverage
does not establish a current token's authority or execution readiness. Snapshot
failure returns unavailable rather than inventing zero counts. Metrics keep no
presence or authorization cache.

Origin and capacity rejections before HTTP admission update only
`gateway_boundary_rejections_total{reason="origin"|"capacity"}`. They never queue
audit disk work outside the request limit. This fixed anonymous aggregate family
is separate from audit-event attempt counters. Admitted authentication, grant, routing
and oversized-body decisions retain their metadata audit attempts. A counter-only
boundary rejection is not an audit write or a claim of audit persistence.

The Recorder validates metadata before either sink. Failures remain sticky on
protected health without changing admission, task results or original errors.
Audit persistence is synchronous and can add caller latency; no event-dropping
queue is introduced. Private audit segments rotate at 10 MiB, retain at most
100 MiB and expire after seven days by deleting complete old segments. Operator
access follows the owned private audit directory and files; no external telemetry
service or payload redaction pipeline is required.

The `device_credential_denied` audit event records a fresh registration whose
verified client-certificate identity Registry rejected with a sole policy
denial. Its `credential` object contains only `device_id`, `epoch` and
`generation`, copied from public certificate identity metadata. It includes no
certificate bytes, keys, tokens or native error. Existing-session checks,
duplicate connections and wrapped storage failures do not produce this event.
Metrics count the fixed event code without identity labels. Recorder failures
remain sticky on protected admin health and do not change authentication.
This event establishes Registry rejection of that identity, not a unique
certificate fingerprint or an exclusive reason for rejection.

This is a single-instance MVP with SQLite, no broker, no offline paid-work queue,
no arbitrary remote shell and no duplicate execution engine. Filesystem access
uses the closed Native typed read interface under the selected account's OS
permissions and current access policy.
Existing local, SSH and TUI workflows continue through Delegate's own owners.
