# Product boundary

Gateway exposes authenticated HTTPS MCP and routes typed controls over outbound
connector WSS. It does not implement provider execution or a second task ledger.
Delegate alone owns admission, permanent refusal, launch, cancellation and
accepted results. Gateway operation state correlates immutable requests and
observations; possibly-sent work is resolved/fenced by its existing identity,
never retried with a fresh task ID. Connector uses public installed Delegate CLI
capabilities and fixed argv/stdin, never private task files, arbitrary CLI
commands, a shell, provider APIs or Pueue. Typed device filesystem selectors may
name any account-readable path; Native alone resolves and reads them.

Identity, registry, routing, contracts, transport, MCP and connector have
separate responsibilities. Root freezes shared contracts before dependent work.
The connector requires the public CLI capabilities implemented by the separate
Delegate prerequisite candidate. Validate the selected executable's capabilities
before use. Candidate tests establish compatibility for that tested build.

## Installed executables

Resolve the selected independently installed executable and run it in place.
Do not copy, stage, fingerprint or hash installed executable contents. Validate
public capabilities and required behavior; versions/paths alone are not proof.
Pinned source/archive integrity, task/result digests and diagram checksums are
separate legitimate data-integrity checks. An owned candidate build is allowed;
it does not prove compatibility of a different default installation.

## Security and evidence

External OAuth principal derives from verified issuer/subject. Gateway owns
device ownership, access scopes, legacy project grants and revocation. The
existing device profile owner owns access mode/revision, optional workspace
approvals and private connection credentials. New profiles default to unrestricted
filesystem/cwd access; reconnect and ordinary migration preserve saved semantics.
Explicit workspace restriction controls routing, not OS rights.
Delegate alone owns provider/model/effort support, execution permissions,
budgets, their defaults and validation. Gateway and connector forward that
intent; neither maintains a second execution ceiling. Discovery is dated
advice, never an execution allowlist. Revocation is checked before
sends/responses. Recovery never restores lost authority by
assumption. Request/reply success, online transport and cancellation acceptance
are not execution success, readiness or confirmed closure. No prompts, requested
file/result content, tokens, keys, raw native errors or user paths in diagnostics
or metrics. Requested file names and bytes are authorized response data, not
diagnostic output. Do not scan, classify, filter or redact requested content.
Workspace and automatic OS temp scopes retain their containment when explicitly
selected. Device scope uses normal account OS path semantics and byte-safe
selectors without hidden filename/content exclusions. Filesystem and selector
reads recheck current profile access before Start and each unreleased response.
Admission and existing-only recovery check current access through Start;
historical task output retains its operation, root and configuration authority.
Bytes already delivered cannot be recalled. Approved scopes are routing
boundaries, never an OS sandbox for provider execution.

New Gateway request versions select Native's unrestricted execution default;
explicit modes and old request/continuation permissions retain their original
meaning. Unsupported Native contracts refuse explicitly; Gateway never silently
narrows a mode or substitutes a provider. Native is still the only permission
resolver. Admission, current execution evidence, publication and canonical closure
remain independent facts. A failed refresh has a concrete control error and
currently authorized dated context, not a guessed task failure or current state.
Local Native reads use the configured root guard without fabricating Gateway
origins or a second lifecycle ledger; known attributed tasks keep their original
operation authorization.

No provider adapters, private supervisor control, distribution machinery or
external service provisioning belong in this repository. See [architecture](../../docs/architecture.md)
for current milestone contracts and implementation limits.
