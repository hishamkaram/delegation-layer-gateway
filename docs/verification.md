# Verification and delivery gates

## December 6 Codex and paired-source verification

The paired source gates passed for Native
`d39385d8b56a594f461c425e57a0f672d22b24c0` and Gateway
`3ca0e2a830026f07852305bd57248a7c14660997`:

- [Native CI, 22 successful jobs](https://github.com/hishamkaram/delegation-layer/actions/runs/47588679756),
  including Linux/macOS engineering, lifecycle acceptance and distribution
  installation checks.
- [Gateway CI, three successful jobs](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/47592094940),
  including the complete Linux/macOS engineering gates and contributor tooling.
  Its acceptance checkout uses the exact Native revision above. The tested PR
  merge trees matched their corresponding source-head trees.
- Independent Sol, Opus and Kimi reviews, affected security/concurrency review,
  a separate test-with-evidence audit and Opus's evidence challenge completed
  their recorded correction scopes without an outstanding confirmed finding.
  Passing reviews do not establish untested live behavior. Symbol vulnerability
  scans reported no affecting symbols or imported-package findings; they also
  reported required-module findings not apparently called. These are not claims
  that every dependency is free of vulnerabilities.

The operator verified Codex execution from ChatGPT and continuation from both
ChatGPT and Claude.ai on the physical Home Mac. The tasks preserved their Native
session, recalled the predecessor's marker, published complete results and
reported canonical closure. Defaults selected unrestricted execution. Sealed
provider logs contained the requested command's start/completion pair and exit
code zero. These were the deployed Gateway `2c85d8db` and Home Native `343dc001`
cases, not deployment proof for the final source revisions above. Codex is the
only provider selected for this acceptance; no other provider was substituted.

An owned Darwin/arm64 CLI built from the exact Native revision above separately
passed public-read acceptance against Home's original Native root. It read all
200,000 fixture bytes in four ordered, version-consistent ranges through EOF,
paged the directory, and read an Arabic filename through its byte selector. A
device-scope read outside the workspace also returned the exact fixture bytes.
Missing files, directory-as-file reads and a nonnumeric offset produced explicit
`not_found`, `not_regular_file` and `invalid_request` failures without a partial
filesystem payload. The same existing Codex successor remained ended, committed
and canonically closed with no stops. Its 404-byte result and 1,800-byte sealed
stdout were read through successive ranges/cursors to EOF and matched their
accepted digests. Filtered history returned that task; this does not establish
current lifecycle observations for every historical task. The original root
guard was preserved, all directly invoked processes joined, and the newly owned
workspace fixtures and candidate installation were removed.

The first read controller used an unsupported flag for access inspection and
stopped before creating its fixture. A later fixture setup was refused by the
Home filesystem for an invalid UTF-8 filename; its created files were cleaned.
Those attempts remain failed setup records. The successful Mac case covers the
valid Arabic filename, not arbitrary invalid UTF-8 filenames. Original Home
access inspection separately reported unrestricted mode at revision two.

**Unverified:** deploying the final pair, a package/default-installation claim
for that pair, Cloud refresh and [seven elapsed days](cloud-login.md#acceptance-evidence),
and the unresolved process closure from the separate superseded S10 fixture.
These reads did not change Home's running service or the shared Gateway, and
did not target Office. Existing successful evidence retains its stated source,
platform and runtime scope; the historical checkpoints below are not rewritten.

## December 4 Native parity implementation checkpoint

Implementation started from Gateway
`a3ab93ccf481f8292973fb7c2fb924db73c254e0` and Native
`4eadc031b3bab228c3162c0c840b5af47ca11f4c`, preserving the existing explicit
finite/unlimited execution-budget contract. Bounded workers own Native access,
Native observation/read APIs, SDK/connector/transport and Gateway presentation;
Root integrates exact source manifests and owns the two-PR delivery.

The initial development checkpoint recorded the evidence below. Later corrections
and current limits follow; none of these records alone is final paired-head proof:

- The selected compiler and compiler tool report Go 1.27.4 with matching explicit
  `GOROOT` and `GOTOOLCHAIN=local`. Pinned repository tool guards passed.
- Native argument tests ran five top-level cases (30 run events including
  subtests) through `go test -json`, exit 0 in 19.308 seconds. An earlier empty
  filter was compilation only and supplies no runtime proof.
- An owned Native development CLI, built using a development `go.work` SDK
  candidate, read 199,947 fixture bytes in four pages through an absolute symlink
  and non-UTF-8 filename. Each CLI read exited 0; independent fixture bytes/digest
  and EOF matched. Fixture files/root were removed after all invoked CLI processes
  exited. No provider/model task was invoked. This is one Linux filesystem case,
  not connector/WSS/MCP or installed-provider proof.
- Native `make check-docs` passed in 100.611 seconds against development linkage.
  It includes configured harness/routing/diagram/docs checks and the provider-guide
  catalog assertion; it is not the final normal-module `make check` gate.
- Worker-focused race/CLI/byte-path/provider-frame and publication-guard checks
  have individual source manifests and raw records. They do not replace Root's
  integrated gates or independent audit.
- Native `e414c741a62f1c899ee2a49e5d5a0101372fffbc` consumes immutable SDK
  `0376217408bb392c5f2733a484b8ba2c1a0d05bd` through ordinary module version
  `v0.3.1-0.20261204222402-0376217408bb`. `go get` and `go mod tidy` passed with
  `GOWORK=off`, no replacement, and all 122 consumed source inputs matching the
  archived SDK. This establishes dependency identity, not final build readiness.
- The complete Native `make check` at that revision exited 2 after 1,188.256
  seconds. Static checks, tool verification, packaged skills, diagram checksums,
  formatting, configuration and vet passed. Lint reported one added test
  diagnostic above the complexity limit and its configured five-minute timeout.
  Downstream runtime, Python, CLI/TUI and vulnerability stages were not reached.
  Cross-package compilation used `GOFLAGS=-p=1`; this is not default-parallel CI
  proof. The diagnostic repair is included in Native A3 below; this failed run
  remains failed.
- Independent Sol and Opus source reviews have produced repairs and further
  findings; their scopes do not establish whole-pair approval. The separate
  SDK test-evidence audit and fresh Opus challenge verified the immutable source
  linkage and bounded race/lint records. The challenger identified two test
  protection gaps; both test-only corrections are now integrated, and the
  independent auditor confirmed their exact postimages and focused race/lint
  evidence. The later Opus challenge of those corrections and whole-pair audit
  remain pending. No historical failed broad run has been converted into a pass.

Native A3 `b649840ffbd800286bdf270cf483688bb3dc1f22` adds the diagnostic
repair and finalized ownership/closure diagrams. Its documentation gate passed
in 104.211 seconds on the same production source and final diagram assets.
Owned Linux CLI/runner builds passed with ordinary SDK S3 module linkage; both
artifacts' module metadata confirms that exact SDK version and no replacement.
The complete A3 gate passed static, package, formatting, vet, configured lint
and its rejection/tooling fixtures. Its app race package then reached the
30-minute aggregate watchdog before completing the suite (1,800.385 seconds);
the reported active case had just started and many parallel cases remained
paused. Its outer controller later ended with exit 143 before a final child
Wait or complete Make result was recorded. Remaining package outcomes and
resource closure are unverified. This failed run stays failed; no individual
hang, host cause or successful cleanup is inferred.

Gateway's affected follow-up race checks passed 27 top-level tests with 75 run
and pass events in 315.988 seconds. The subsequent header compatibility race
passed four top-level tests and all 37 run events in 59.805 seconds. Its actual
HTTP pressure regression first reproduced a 429 for parameterized JSON, then
passed canonical, charset and case-varied JSON cancellation after the one-line
repair. Unsupported/malformed media types still reject without Native sends or
retained charges. Configured six-owner scoped lint passed with zero issues in
18.509 seconds. These focused results do not replace the complete Gateway gate.
At that checkpoint, all 122 SDK inputs consumed by Native matched the immutable
S3 archive. Gateway's two additional SDK test files did not require a different
Native pin. The later formatter-only S4 change is recorded separately below.

Native A4 `915b8f93cd211ab854e1417124da34f1258e11b6` consumes archived SDK S4
`2d5ee9714f6e7d2dc10c0a75e60e1d880d5b1b12` through ordinary module version
`v0.3.1-0.20261205010638-2d5ee9714f6e`, without a replacement. All 122 downloaded
consumed inputs matched. S4 adds exactly one LF to the legacy wire types; the
other 121 inputs are unchanged. This corrected the formatter failure in the G5
Gateway gate, which had passed 484 Python tests in 130.587 seconds and Ruff
before stopping without reaching Go runtime tests.

A4 also completes the Darwin test's explicit scope cases and teaches the strict
acceptance reader the valid persisted device-path feature and its prerequisite.
The reader's nine-method file-backed regression module failed before the repair
and passed afterward; scoped Ruff and ty passed. Configured Darwin/arm64 lint
and test cross-compilation passed on Linux; the binary was never executed.
Independent Sol source review confirmed both repairs. The new
[Native CI run](https://github.com/hishamkaram/delegation-layer/actions/runs/47459712472)
completed with distribution build/install disabled. Linux passed; macOS failed
four byte-name fixture assumptions. A5 repaired those tests while retaining actual
byte-name positives on capable filesystems and mandatory Unicode positives.

The separate Opus evidence challenge found stale inputs in the earlier ten-leaf
Native deadline run. The independent auditor confirmed seven changed recorded
inputs, including observation/error code and the test. That historical pass
does not prove all final cases. The later records covered refresh deadline and
valid-present-root replacement; eight other deadline leaves had no final-source
execution proof. The fresh complete A4/S4 deadline-family race then passed in
365.772 seconds: both root and attributed families, all ten deadline partitions
and both valid-present-root replacement leaves, with zero skips. The independent
auditor confirmed this closes that stale-input gap at its recorded source.
Original reports, failed runs and the separate corrigendum remain retained.

The earlier Native-access proof record that hashed an installed executable is
invalid process evidence and excluded from compatibility/acceptance. Its
replacement uses path/version metadata, native generated schema and schema-file
hashes. No installed executable-content digest is an acceptance requirement.

### December 5 correction and source checkpoint

Native A7 `343dc001795ed20780a5cf630b98fc40905ddc3f` consumes immutable SDK S5
`e669d48b032f205fe5659ac87c427444ce54f3e1` through ordinary module version
`v0.3.1-0.20261205021404-e669d48b032f`, without a replacement. The 122
consumed inputs comprise 119 package inputs and three module/toolchain metadata
files. All match the downloaded normal module and the immutable SDK archive.
S5 preserves ten fixed Native filesystem failure stages that the connector had
previously removed; unknown/private stage strings still redact.

The earlier [A6 CI](https://github.com/hishamkaram/delegation-layer/actions/runs/47467366109)
passed the complete Linux gate and Linux acceptance. Its macOS core gate failed
one further byte-CWD test at `mkdir` with `EILSEQ`, before the product read.
A7 adds a mandatory Unicode public-read case and keeps the accepted-byte case;
only actual OS refusal takes a separately checked Native refusal path. No test
is skipped by OS name. A7 also fixes the result CLI parser's zero-length dummy
descriptor, which rejected every `task-read result` before descriptor I/O. The
actual caller descriptor, committed outcome, root guard, digest and range checks
remain authoritative at the existing I/O/read boundary.

Gateway G11 `76684a774fd7d154865e910b5cb479144f9df9f5` adds two MCP output-schema
corrections and their regression protection. Filesystem entries keep their closed
legacy-relative and device-absolute variants, including a historical empty legacy
key. Native byte ranges use Go's base64 string or null encoding instead of an
inferred JSON array. Neither correction changes the Native/SDK wire contract.
The causal empty-log TLS/official-SDK regression failed at output validation on
the old production and passed with the correction using the same test source.
The expanded final race partitions passed nine top-level tests, 28 run/pass events
and 25 leaves without skips; configured MCP lint passed with zero issues.
These are fixture contract results, not full-process or installed-provider proof.

Independent Sol and security/concurrency correction reviews found no additional
confirmed defect in that scoped Gateway/parser delta. Opus independently confirmed
the two A6 defects at its A6 snapshot; subsequent Sol review confirmed their
source repairs. The separate test-with-evidence audit accepted the byte-schema
records and their limits. Its complete original reports are retained unchanged
for the separate Opus evidence challenge. Final integrated reviews and current
full gates remain required; no review is inferred from a runtime pass.

The [A7 CI](https://github.com/hishamkaram/delegation-layer/actions/runs/47475865945)
was submitted with distribution build/install disabled. Its result and the final
Gateway exact-head gate remain pending at this checkpoint. The failed historical
aggregates and CI runs remain failed even where individual completed checks have
valid source-matched reuse.

**Unverified:** final exact-head engineering gates, final integrated review and
Opus evidence challenge; installed unrestricted-provider execution, provider
interaction/continuation, a full native macOS parity journey, fresh-install
defaults, distinct networks and actual ChatGPT/Claude Cloud acceptance. Native
accepted-outcome plus failed Native current-refresh context through the full
SDK/WSS/MCP path remains distinct from the tested Gateway disconnect below.
Historical runs cannot validate these changed contracts.

### Local parity process acceptance

`scripts/e2e_native_parity.py` uses the existing Native process and cleanup owners.
Supply the candidate Gateway and adjacent Native/runner binaries, the selected
installed supervisor pair, the existing helper built with `-tags=e2e`, and the
matching Native source checkout:

```sh
python3 scripts/e2e_native_parity.py --run-native \
  --gateway /absolute/candidate/gateway \
  --delegate /absolute/candidate/delegate \
  --delegate-run /absolute/candidate/delegate-run \
  --pueue /absolute/installed/pueue \
  --pueued /absolute/installed/pueued \
  --fixture-tool /absolute/candidate/gateway-e2e-fixture \
  --delegate-repository /absolute/pinned/native-checkout \
  --work-parent /short/owned/parent
```

The opt-in journey plans exactly two zero-paid, read-only Pi fixture executions:
one local task and one Gateway-attributed task, each with a 30-second budget.
Use a short private parent under the home directory: the Native state root must
remain outside the provider-writable OS temp tree.
It checks unrestricted file selection, byte paths, full range reads through EOF,
local and attributed task reads, current facts, repeated confirmation without
resending, disconnect observations and revocation. An unsupported omitted
execution permission must fail before another provider execution. The retained
summary must establish task/process closure and cleanup; an HTTP error or a
closed socket does not establish either.

The first G3/A3 actual-process attempt failed before provider execution: the
parity controller parsed stdout from an enrollment command that writes its token
to a file. The retained attempt count is zero. Its cleanup also reported an
unconfirmed Native root/process disposition; those paths remain retained while
the cause and supported cleanup are investigated. This attempt is not a parity
pass. The controller repair has passed focused tests and independent review.
The A4 reader repair now accepts this valid empty root. A separate supported
cleanup attempt retained the selected owner/daemon evidence. A subsequent passive
exact-owner observation confirmed retirement and released its capture pin; it
could not recover the original process Wait. That missing original Wait remains
unconfirmed and the old paths remain retained. No PID adoption or path deletion
was used.

The second and third attempts failed before provider execution, first on a
missing required scope selector and then on the filesystem MCP output schema.
The fourth passed filesystem parity but Native correctly refused the test root's
placement under the provider-writable temp tree. Those attempts reported cleanup
confirmed and zero provider executions. The fifth used the corrected home-based
parent: both planned tasks committed and closed, but the overall journey failed
at the empty-stderr MCP byte schema. Its two tasks were never replayed.

The sixth fresh journey passed in **67.165 seconds** using the G11 driver and
source-matched owned Gateway/Native A7 candidate binaries with ordinary SDK S5.
The final test-only extraction changes no compiled production input. Exactly two
new read-only Pi executions ran, with no concurrent or over-limit attempts; four
synthetic executions ran across the fifth and sixth fixtures in total. The run
verified 262,937 file bytes through EOF, symlink/hidden/byte paths and CWD,
changed-version and stale-access refusal, local task history through EOF,
Gateway-attributed Native result bytes and empty EOF, log bytes, dated Native
facts and repeated confirmation without another send. Pi's unsupported omitted
unrestricted execution permission returned `unsupported_permission` without a
provider launch; cleanup retained and resolved that original operation identity.
Pi interaction explicitly returned `interaction_unavailable`.

After an owned connector stop and Wait, status returned `device_offline` with
the same authorized dated Native facts and their observation time. Revocation
then returned `not_found` with no historical snapshot. Both actual tasks have
successful canonical worker Wait and empty execution scopes; the journey and
its owned-process cleanup completed successfully. Evidence paths remain retained.
This is one local Linux fixture journey, not an installed-provider or cloud pass.

This journey does not prove Codex unrestricted execution, provider interaction
or continuation, installation defaults, native macOS, distinct networks, or
actual ChatGPT/Claude Cloud behavior. Those require separate evidence.

## November 14 public Native onboarding checkpoint

**Verification is still in progress.** Native correction
`0a17c93cda0717bdd8cf28d24142e3c35d66d38d` supplies an absolute working directory
to the existing isolated OS-command owner. Live token enrollment exposed the
previous empty-directory rejection before systemctl or launchctl could start.
The regression failed on that preimage, then passed real helper execution on
Linux and native macOS, including canonical executable selection and callback
exits 0 and 23. No execution owner or protocol validation was replaced.

The trusted test Gateway was explicitly migrated from schema 7 to 9 after
stopping its systemd owner and keeping a protected offline backup. Gateway
identity was preserved. The new configuration and service definition were
installed, and the operator applied the Nginx update. Public system-trusted
HTTPS checks returned Native descriptor 200, OAuth resource metadata 200 and
unauthenticated MCP 401. The first private backend health probe omitted the
enabled trusted-loopback IP header and returned 429; that failed verification
is retained. A separate read-only probe supplied the actual socket address and
verified the expected descriptor and active service. No migration was replayed
and no old registry backup was restored.

Actual new-flow evidence now includes:

- Browserless Native enrollment using one private operator token, followed by
  the default Linux user service. After the runner correction, the same profile
  and generation-1 credential started successfully, without reminting a device.
- One approved ancestor and dynamic nested-project resolution through the public
  MCP endpoint, preserving the exact requested device. The service dispatched
  one installed `claude:print` task with read-only permission and a 60-second
  budget. The SDK client verified its accepted 60-byte result, SHA-256
  `c07bf5bb13229e3af6157a3f150eaeb856c534a5c16be5147fc7460d60ac4107`,
  canonical execution closure, task cleanup and all helper joins.
- Public headless Device Flow with human approval, certificate issuance and a
  dated authenticated outbound WSS connection event. The original foreground
  invocation stopped through its own terminal and returned exit 0; the identity
  lease was free and the exact temporary credential was revoked. This test
  dispatched no provider task and did not test a desktop service.
- Office browser activation reported automatic by the operator. Independent
  observations matched its running LaunchAgent to the intended candidate and
  test profile. The saved workspace ceiling was explicitly set and independently
  listed as only `claude:print`, read-only, maximum 60 seconds. This proves that
  effective workspace ceiling, not every field of the saved connection profile.
- Browserless one-token enrollment on the physical Home Mac, using the explicit
  foreground mode. A new child directory was created after one ancestor approval;
  a separate workspace listing preserved its ID, revision and Claude/read-only/
  60-second ceiling. Dated authenticated WSS events established overlapping Home
  and Office connections on the operator-confirmed separate Internet connections.
  Creator Ctrl-C stopped the original Home invocation; its exact Native and SSH
  handles both returned exit 0. The transferred token copy was removed after
  those joins, and Gateway confirmed disconnect and exact credential revocation.
  This did not test Home provider execution, GUI service installation or remote
  project resolution; the latter was measured separately on Linux.
- Linux service stop, exact-device offline observation, restart and readiness
  of that same device. An observation mistakenly overlapped the deliberate
  outage and returned `device_offline`. A subsequent read-only observation of
  the original operation succeeded after reconnect, with the same accepted
  result and closure; neither observation dispatched another task.
- The E2E machine principal could not discover the human-owned Office device
  or read its workspaces explicitly; the latter returned `not_found`. Actual
  prompt and result canaries were absent from four Gateway audit segments and
  the private metrics response. No provider content was printed by that check.

These are distinct process, service, authentication, authorization and installed
provider results. Successful Office provider execution, further two-device task
acceptance and network-change recovery remain separate gates.

The subsequent Office Cloud attempt found the exact device online and
Delegate-ready, but its exposed actions lacked `resolve_project`. It stopped
before preparation or dispatch and created no task identity. A separate
authenticated public `tools/list` check negotiated protocol `2025-11-25` and
returned all fourteen server tools, including `list_workspaces` and
`resolve_project`. That confirms the server advertisement; it does not establish
which ChatGPT action metadata or workspace controls hid the tool. After the
operator refreshed the connection, both tools became available.

The subsequent actual Cloud attempt resolved the selected project and prepared
and dispatched exactly once. Operation `c6208072f3ebaa122c9f57f934b041d3`, task
`571b65d8a1023353ae34aa31d456d077`, reached resolved delivery and canonical
`registered-native` execution closure with no reservation. The client reported
three retryable pending result responses. Independent public Native status and
collection of that same task instead established rejected publication:
`provider_authentication_failed`, with collection exit 4 and
`provider_output_rejected`. No accepted result was produced. Closure proves the
execution ended; it does not prove the requested PONG was produced. The cause of
the difference between the working Terminal and service authentication contexts
is unverified. No second dispatch, replacement task, recovery or login was run.

Source review found that the embedded adapter maps clean rejected collection
to pending, and Gateway's dated cache does not retain the fresh verdict needed
to return a final collection error. The source correction is now implemented;
publication, deployment and live collection remain separate gates. The exact
failed guarded envelope from the Cloud invocation
was not captured; the Native rejection and the source defect are separate
verified observations.

Linux cleanup subsequently revoked the exact temporary credential once. Typed
audit events recorded its disconnect and denial of that same credential;
Native disconnect uninstalled its exact user service, and the identity lease
was free. Seven original control processes joined. State, profile and task
history remain retained; Native daemon closure and removal of the spent private
token are unverified. No further provider task was launched.

That cleanup exposed a proof-reader compatibility defect before any mutation:
the shared Python audit reader rejected valid Go-produced `root_only` control
rows. The corrected reader validates the closed root-control classes, exact
boolean type and root/project correlation. Its 23 tests and pinned Ruff checks
passed; a preimage counterexample failed for the intended defect. A separate
live read validated 2,084 unfiltered records, including all five root-control
classes. Actual Sol and Opus accepted this two-file correction in turns
`dec01c03df80862c4ffbde05e4c52107` and `2ef4c554450c0df2fcafd16d623e45fc`,
and an independent native security/concurrency review found no P0/P1/P2 in that
scope. These reader checks do not prove the pending result correction.

The rejected-result correction keeps Native collection and its session-release
step. Only actual clean collection exit 4 can proceed to a fresh healthy guarded
resolve; matching receipt and rejected outcome are required before translating
bounded metadata. Gateway applies that observation first, then returns existing
nonretryable `result_unavailable`. Registry errors take precedence and rejection
alone never releases an execution reservation. No schema, wire code, persisted
rejection authority or public status field was added.

Actual Sol `gpt-6.1-sol` high and Opus `claude-opus-5-5` high reviewed the
integrated code in turns `47b125e3daabcd2e1c0c79d56acfbc34` and
`e26b7c41eae15a4638cce63c1b8a5b86`. Root validated and read both complete
accepted answers. Neither found a P0/P1/P2 in that scope; the independent native
security/concurrency reviewer also found none. Review corrected earlier proposed
Failure-code and empty-Error gates against Native source, and rejected a
server-only shortcut because it would skip Native session release. Later small
follow-ups made one existing success case cover pending-to-rejected transition,
made the two Native collect watches explicitly zero, and documented both mixed
version directions. The fixture header extraction remains necessary to preserve
the unchanged complexity floor without duplicating header-fault ownership.

Validation on pinned Go 1.27.4:

- `make check` passed in 361.914 seconds on unchanged captured inputs: complete
  race suite, tagged E2E helper race test, build, vet, lint, formatting, Python,
  harness/docs and vulnerability checks. Python executed 386 tests with eight
  skips; both Go lint invocations reported zero issues.
- `go test -race -count=1 -timeout=5m ./internal/connector` passed again in
  24.591 seconds after the success-case transition amendment;
  `golangci-lint run ./internal/connector` reported zero issues, and the pinned
  formatter check was empty. Unchanged package results from the complete gate
  were reused rather than rerun for this test-only amendment.
- Native's real-store public-CLI regression collects the same rejected task
  twice with diagnostic Error and then resolves its matching immutable receipt
  successfully. The five-test race union covering that contract, deferred store
  close, final context failure, authentication fault preservation and idle-timeout
  continuation passed in 4.671 seconds. Native app vet/lint and formatting passed.
  After explicit `--watch 0s` was added, the amended regression passed again in
  3.179 seconds. This fixture has no provider session or guardian closure and
  does not establish either.
- Adapter and service preimage counterexamples failed on the intended pending
  misclassification; the fixed tests passed. Real SQLite and MCP consumer tests
  preserve accepted descriptors, error precedence and independent closure/quota
  rules. Original check processes joined.
- `govulncheck -tags=e2e ./...` found zero reachable and zero imported-package
  vulnerabilities. Its three module-level findings concern unused HTML and
  OpenPGP packages: [GO-2026-6866](https://pkg.go.dev/vuln/GO-2026-6866),
  [GO-2026-6860](https://pkg.go.dev/vuln/GO-2026-6860) and
  [GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932).
  A separate `go list -tags=e2e -deps ./...` confirmed neither
  `golang.org/x/net/html` nor `golang.org/x/crypto/openpgp` is imported in this
  tested graph. This is not an assertion that all required modules are free of
  vulnerabilities or that another platform has the same graph.

Native revision `c74d79cd4853cea0afdc03f9f4a83261cc91729e` now pins published
Gateway SDK `2e6a269496c130aba4714ec4e2937c92786f9b9c`, with no module
replacement or other dependency-version change. Downloaded adapter source
matched the reviewed source bytes. `go test -race -count=1 -timeout=5m
./internal/gatewaycommand ./internal/gatewayservice` passed against that pin
in 4.488 and 24.649 seconds respectively. Gateway acceptance CI selects that
same Native revision.

Gateway correction CI at `2e6a269` passed Linux, macOS and harness jobs:
[correction run](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43584964281).
The follow-up pin review used actual Sol turn `eb775e96dfabc40aee0fd06f16032d49`
and Opus turn `ec9a9bd625e4c16ade6715dcfc7ec9a9`; both complete accepted answers
were validated/read and found no P0/P1/P2 in their inspected scope. Feature
commit pins must still be aligned with retained merged commits/tags before
release or branch deletion.

The actual local process scenario then passed against Gateway `2e6a269` and
Native `c74d79cd` in 66.908 seconds: two embedded connectors, exactly three
literal Pi fixture attempts, dynamic nested projects, duplicate identity,
same-path replacement before/during execution, restart/reconnect, cancellation,
result checks and metadata canaries. Canonical closure covered all three tasks;
two completed worker Waits returned 0 and the requested cancellation returned 1.
The driver reported `native_connect_passed`, cleanup confirmed and no cleanup
errors. Original driver/controller owners joined and private evidence paths
were retained. This is actual fixture execution, not installed-provider,
physical-Mac or Cloud proof.

The later deployment and Cloud checkpoint used the published SDK correction
`2e6a269` and Native `c74d79cd`:

- Gateway Linux/macOS/harness CI at `c9ac6cf` passed:
  [Gateway integration run](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43587760410).
  Native Linux/macOS and auxiliary checks at `c74d79cd` also passed:
  [Native integration run](https://github.com/hishamkaram/delegation-layer/actions/runs/43585217054).
- The trusted test Gateway was updated through its existing systemd owner.
  Stop/start completed, the selected runtime matched the owned source build,
  configuration and Gateway identity were preserved, and no registry migration
  or backup restoration was performed. System-trusted backend/public discovery
  and OAuth metadata checks passed; unauthenticated MCP returned 401. Deployment
  dispatched no provider task.
- The operator applied the rebuilt Office Native pair from an Aqua Terminal.
  Independent read-only receipt collection passed all fourteen checks: original
  Native stop/start/status waits returned 0, the active file identities matched
  the source-built pair, both publication barriers completed, and required
  owner/descriptor finalization reported no error. The observer did not adopt
  the operator's parent Python process or claim its Wait.
- Gateway independently recorded a fresh authenticated Office WSS connection
  at `2026-11-14T13:58:37.635982929Z`, using the same generation-1 credential.
  The connection counter advanced from 4 to 7 within the same Gateway boot.
  This proves dated connectivity separately from OS-manager registration;
  neither establishes provider authentication or execution success.
- The operator then shared an actual ChatGPT Cloud report for the same existing
  operation and task above. `get_task_status` preserved resolved delivery,
  no reservation, terminal `registered-native` closure and reference SHA-256
  `6ad1ae4b91160679210c2e781404ccbece851388fd558e62701bad8b9ba5fc84`.
  One `collect_result` returned `result_unavailable` with `retryable: false`.
  No accepted descriptor or bytes were returned. The operator reported no new
  preparation, dispatch, retry, recovery, login or device switch. This is
  user-reported actual Cloud rejection-handling evidence, not an independently
  captured raw MCP transcript or a successful PONG probe.
  Retained Gateway audit metadata corroborates one status and one collect after
  the update, both with replies received. The collect uses the existing
  `control_unknown` convention for a remote error; that audit row does not
  independently establish the reported error code or retryability.

A separate, deliberately authorized fresh Cloud probe then used the same exact
Office device and existing project handle, with `claude:print`, read-only
permission and a 60-second budget. The operator reported one preparation and
one dispatch: operation `4915763e90b16b32b230bc13ebe80b69`, task
`900639f17576bc204a5d1b258f1ab0b5`. Initial delivery was `possible_send`; final
delivery was resolved, with terminal `registered-native` closure, no reservation
and closure reference SHA-256
`f19757acf737dfd61769011ec4e86c7143c58dd0baa4cadf87c838a6b9409977`.
The retrieved result was exactly four UTF-8 bytes, `PONG` (`UE9ORw==`), EOF true,
with accepted descriptor SHA-256
`95784973cc639977bff93619700168505cb8f7855e44fa643d34622a43706c87`.
The Cloud client reported independently calculating that hash with Python.
Root also recomputed the supplied four bytes' digest, but did not independently
retrieve them from Gateway. No redispatch, recovery, login, credential change,
project re-resolution or device switch was reported. This is actual Cloud
success reported by the operator, not a raw transport capture. Advertised
authentication and execution readiness remained `unknown`; the successful
task establishes execution for that attempt without changing those fields or
explaining the earlier authentication rejection.

Independent public Native status and collection of that new task both returned
committed publication with the same four-byte descriptor and SHA-256; their
original Native/SSH command owners joined with exit 0. These observations read
no result bytes and do not independently attest guarded closure. Gateway's
administrative metadata separately matched that operation/task as terminal,
resolved and unreserved. This corroborates the Cloud report without replacing
its stated provenance or promoting a cached observation to Native authority.

The original rejection remains final; the new probe has separate task identity.
Historical unresolved cleanup evidence remains open independently of these
passing checks. The Home checkpoint below supplies separate evidence; other
missing matrix categories must not be inferred from either provider result.

### Home browser onboarding and installed-provider checkpoint

The physical Home Mac built the exact Native `c74d79cd` source with Go 1.27.4
for Darwin arm64, using the SDK at `2e6a269`. Source and candidate metadata
matched the retained build receipt, and the original build/SSH command owners
joined. No installed executable contents or credentials were copied or hashed.

The first test setup used a 103-byte canonical state-root path. That exceeded
the documented macOS limit: Native adds 14 bytes for its owner socket, whose
encoded path may contain at most 103 bytes. This was an unsupported fixture
setup, not evidence of a missing task engine or initialization step. The exact
original admission envelope was not retained, so its first failing branch is
unverified. Its one operation remained uncertain until an explicit Cloud
cancellation through Native's existing refusal/fence path reported confirmed
closure. Gateway subsequently showed refusal, resolved delivery and no
reservation. This does not prove the task was never sent. The operator
disconnected that test service. A retained `credential_revoked` audit event at
17:20:34Z binds revocation to that exact old device, after its generation-1
disconnect. This is device-scoped revocation: Registry invalidates its
credentials together, rather than emitting an epoch-specific revocation row.
The old root, history and refusal evidence were preserved without moving task
state.

A separate new root used a 49-byte canonical path. The operator connected it
from an ordinary macOS Terminal with the browser flow and default managed
service, without tmux. One workspace ancestor was approved with only
`claude:print`, read-only permission and a 60-second ceiling. A child directory
was created after that approval; a separate listing preserved the workspace
identity, revision and policy. Cloud resolution selected that exact child and
device, establishing dynamic-project use through this Home service.

The first task under the supported root reached terminal closure but had
rejected publication. Public Native status/collection established
`provider_authentication_failed`, with collection exit 4 and
`provider_output_rejected`; Cloud collection returned nonretryable
`result_unavailable`. No accepted PONG was produced for that task. The operator
then reported the selected Claude CLI's Terminal metadata as logged out and
performed login themselves. That current metadata does not reconstruct the
failed task's complete historical authentication context. Root did not log in,
inject credentials, retry or continue the rejected operation.

The operator deliberately ran one new Cloud probe using the same Home device
and existing project handle: operation `ee4138553d7eb4611fc31e4c61034914`, task
`a48f2dee9ed8432ceee8dab3f37f7eb9`, `claude:print`, read-only, 60 seconds.
The report records exactly one preparation and one dispatch. Initial
`possible_send` resolved to terminal `registered-native` closure with no
reservation and reference SHA-256
`3dc5b3c8289493907a9e6e936479f63a20c7767b7b2330860e8ea6b21484f515`.
The accepted result was exactly `PONG`, four UTF-8 bytes, base64 `UE9ORw==`,
EOF true, SHA-256
`95784973cc639977bff93619700168505cb8f7855e44fa643d34622a43706c87`.
The Cloud client reported independently calculating that hash from the
retrieved bytes. Root recomputed the reported bytes' digest, without separately
retrieving Gateway result bytes. This is operator-reported actual ChatGPT Cloud
acceptance, not a raw transport capture. Gateway audit independently recorded
one preparation and one admit, with no redispatch or admission recovery. No
login, device switch or network change was reported during that new probe.

Independent public Native `status` and `collect --watch 0s` both exited 0 and
reported the same committed outcome and four-byte descriptor. Candidate/root
metadata matched; all original Native/SSH owners joined, with no pending
helper. Those observations read no result bytes and did not independently
attest guarded closure. Gateway metadata separately matched the exact task and
operation as terminal, resolved and unreserved; all twenty recorded operations
were unreserved at that snapshot. Audit health and both current device
connections were healthy at the recorded checkpoint. Home and Office using
separate Internet connections remains operator-attested.

The operator then disconnected Home's original Internet connection and switched
to an alternate connection. Retained audit-prefix commitments validated the
before/after comparison. Gateway recorded disconnect and same-credential
generation-1 reconnect six seconds later, with connection counter 2 advancing
to 3 in the same Gateway boot. The operator's actual ChatGPT Cloud report
retrieved the same completed task's PONG bytes and independently matched its
SHA-256, descriptor and original closure reference. Gateway audit corroborated
status, collection and chunk reads on connection 3, with no Home preparation,
admit or resume after the baseline. Root did not separately retrieve Gateway
bytes or measure the public IP/packet path; the underlying network switch is
operator-attested.

The operator restored the original connection. Gateway recorded another
same-credential reconnect, counter 4. The explicit public managed-service stop
then reported installed=true, state=absent and stop_requested=true. Gateway
recorded Home's disconnect while Office's latest event remained connected.
Service stop does not establish Native-task closure; this task had already
closed. The foreground operator CLI's parent Wait was not adopted by Root.

Starting that same profile then reported installed=true, state=registered and
stop_requested=false. Gateway recorded a fresh same-credential connection,
counter 5. The operator's final actual ChatGPT Cloud read retrieved the original
completed task's PONG, matching its descriptor, independently computed hash and
unchanged closure reference. Gateway audit independently matched exactly
status, collection and chunk replies on connection 5, with no new Home
preparation, admit or resume. Operator-shared service JSON and Gateway's fresh
same-credential connection support managed-service restart and completed-task
access through that connection; this does not adopt launchd's original process
Wait or establish new provider execution. All network and service
checks reused completed-task reads, without another provider dispatch.

[Native CI on the service correction](https://github.com/hishamkaram/delegation-layer/actions/runs/43572730269)
passed on Linux and macOS, including the capacity scenario that failed in the
earlier run. That does not establish the cause of the earlier reported
CPU-pressure refusals or close its missing historical cleanup evidence.
The subsequent complete Native CI at `02e0a225` also passed on Linux and macOS:
[final cleanup revision](https://github.com/hishamkaram/delegation-layer/actions/runs/43577632129).
Gateway CI at `21fbc15` passed both platforms:
[Gateway checkpoint](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43577754779).
Neither run includes the later audit-reader or rejected-result corrections.

Native test-only commit `02e0a2250472c8796708d9e7040f56b110f3069a`
repairs the original recovery fixture and six older early-assertion cleanup
paths. Release markers, root records and helper scripts share one retained base;
the existing Pending/bootstrap/client owners and daemon Wait channels must join
before deletion. Timing, capacity and watchdog assertions are preserved.
The first four-file correction passed the complete control package with one
explicit missing-repair-owner prerequisite skip. The final twelve-file scope
then passed these affected checks with Go 1.27.4:

- `go test -race -count=1 -timeout=30m -json -run '^(TestRecoverPrivateBoundsHungBootstrapAndRetainsLock|TestBindPrivateBoundsSlowReadinessBeforeReturning|TestReconcileInspectionRetainsLeaseForPendingStatus|TestProbePrivateGateRetainsLeaseForPendingStatus|TestPrivateMaintenanceRetainsPendingCommandLock|TestScheduledPrivateMaintenancePendingRemovalRetainsLeaseAfterCustody|TestPrivateMaintenanceAvailabilityDoesNotImplyRemoval|TestPrivateStatusFixture.*|TestScheduledPrivateMaintenanceRetainsWakeWhenProcessLaunchFails)$' ./internal/pueue/internal/control`:
  eleven top-level tests and five subtests passed, no skips, package 27.654 seconds.
- `go vet ./internal/pueue/internal/control`, the pinned formatter on all twelve
  owned files, and `golangci-lint run ./internal/pueue/internal/control` passed;
  lint reported zero issues.
- The exact previously skipped repair-owner case passed with a source-built
  `delegate-run` selected by `DELEGATE_REPAIR_EDITOR_OWNER`: queued and stashed
  subtests both executed, no skips, package 17.561 seconds.
- Two isolated overlays removed retention and daemon-join protection. Each
  failed its intended regression; original rescue owners then joined. These
  expected negative results were not relabeled as passing production tests.

Original check processes joined and the selected source stayed unchanged.
This affected-scope proof does not relabel the earlier package run as a no-skip
run or a complete final-revision repository run. `Client.Close` retains its
existing unbounded natural join; the fixture deadline bounds its explicit
Pending, bootstrap and daemon observations, not that client-owned join.

Actual Sol (`gpt-6.1-sol`, high) and Opus (`claude-opus-5-5`, high) accepted the
final twelve-file correction in turns `edcab52887daeaa76345d2c781f48460` and
`c6c9af59ee375ae988b32a39b0c04f82`. Root validated and read both whole accepted
payloads. An independent native security/concurrency reviewer also found no
actionable P0/P1/P2 in that scope. Opus corrected its earlier normal-path claim:
the bootstrap test already released and joined on success; the defect concerned
early assertions. Historical timeout causation remains unproved.

The multi-task review waiter returned `task_observation_failed` once. A separate
status check and subsequent accepted collection succeeded for the original Sol
identity; no review was redispatched. The underlying failed observation remains
unverified. An optional-record read racing deadline expiry is a source-backed
possible explanation, not an established cause or a completed repair.

Unverified: historical unresolved descendant closure and retained cleanup
provenance described below. Integrated source gates and
scoped correction reviews are recorded above at their actual revisions. The
source and evidence checkpoint below remains dated history.

## November 14 canonical-path candidate

**This extension is not release-ready.** The approved project identity is its
canonical path. Deleting, recreating or recloning a project at that same path is
allowed; the earlier directory-incarnation proposal below is superseded. There
are no project markers or filesystem-specific identity requirements. Native
state-root identity, current path containment and immutable task equality remain
strict. See the [connection guide](native-connect.md).

The published Native candidate is
`bc0e350157ac3a7b6e77a8bc6e616cf67c7d863c`; its SDK pin is
`v0.0.0-20261114055443-0b3b1e9334c7`, without a module replacement. Gateway
checkpoint `2afe9b2` pins that Native source for acceptance. This is a source
checkpoint, not a completed delivery gate.

Actual Sol (`gpt-6.1-sol`, high) and Opus (`claude-opus-5-5`, high) accepted
the final source corrections in turns `603b35b2c1cbc80e0e06d9a489a5784a` and
`0e59988485b43679b07db8f5256dab9e`. Root read both complete committed answers
after validating their payload lengths and SHA-256. Their scoped reviews found
no remaining actionable source P0/P1/P2; full verification remains open.
Independent native security/concurrency review also accepted these corrections:

- Actual successful provider Start retains its sole Wait and finish ownership
  when later project-directory cleanup or lifetime control fails.
- SDK busy and Native pending projections preserve independent hard errors.
  Interrupted Linux service removal reconciles only a verifiably absent unit;
  it does not adopt an unknown cached service.
- Supervisor status and migrate distinguish a genuinely absent selected root
  from missing metadata in an existing root. Regression fixtures explicitly
  set private permissions and cover dangling entries and file ancestors.
- Canonical directory reads retain directory-only open and lexical alias
  semantics, sorting only on alias fallback. Read and close faults are surfaced
  before entries are consumed. Forced read/close fault execution remains
  unverified. The controlled benchmark has overlapping ranges and supports no
  stable speedup or suite-time claim.

The rebuilt final local scenario passed using Native `bc0e3501` and SDK
`0b3b1e9`: actual Gateway and two Native embedded connector processes, exactly
three literal-provider attempts, dynamic nested selection, same-path ancestor
and leaf replacement before/during execution, duplicate resolution, Gateway
restart/reconnection, accepted-result verification and requested cancellation.
All three scopes had canonical closure; controller cleanup was confirmed with
no cleanup errors. The initial rerun rejected incorrectly named candidate
executables before creating a harness; the corrected adjacent Delegate/runner
pair was then used. This is fixture proof, not installed-provider, desktop
service, public-login or Cloud-client acceptance.

An offline copy of the deployed schema-7 registry migrated to schema 9 with
exit 0 and a successful integrity check. All original columns and rows in its
19 existing tables were preserved. The live registry was not changed by that
experiment; clone migration does not prove deployment or safe database restore.

Gateway's earlier full gate passed before the final SDK correction; the final
SDK package race, vet and lint checks passed afterward. The current complete
[Gateway CI gate](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43568525152)
and [Native CI gate](https://github.com/hishamkaram/delegation-layer/actions/runs/43568016396)
are pending at this checkpoint. The fresh Linux Native aggregate is also
running. Office's earlier full platform invocation against `8d6c7714` joined
with failure in its race stage; later Python, CLI/TUI and vulnerability stages
did not execute. That failed invocation is retained and is not current-source
proof. Its failure diagnosis and final-revision native Mac checks remain open.

Unverified: complete current-revision engineering gates; extension-specific
public browser/headless/token login, default user-service lifecycle, actual
installed providers, physical-device/network and Cloud-client acceptance.
Historical interrupted-test descendant cleanup remains unresolved and retained.
Existing MVP proof below keeps its original revisions, date and scope.

## November 13 Native connection checkpoint (historical)

**This extension is not release-ready.** The historical MVP checkpoints below
do not verify the new Native login, embedded connector, user service or dynamic
project flow. The candidate guide is [Native connection](native-connect.md).
Gateway source checkpoint `21b16ef9dbaf590af08ceff366e445a008203add` is published;
the dedicated Native worktree pins SDK version
`v0.0.0-20261113192150-21b16ef9dbaf`, without a module replacement. Native's
remaining worktree changes and Gateway's documentation/controller changes are
not represented by that Gateway commit alone.

The candidate has focused real-SQLite ownership and quota tests, actual
TLS/JWKS/WSS/MCP tests, and transport/runtime race checks. The latest full
transport, runtime and device-hub race runs passed in 97.335, 22.023 and 1.619
seconds. The earlier complete SDK package race run passed in 160.247 seconds;
it predates the final parent-cancellation correction. Native service filesystem
and manager-cache race tests passed in 31.340 seconds. These are package and
fault-boundary results, not a completed repository gate or actual desktop
service acceptance.

Actual Sol (`gpt-6.1-sol`, high) and Opus (`claude-opus-5-5`, high) reviewed the
integrated source through Delegate. The first integrated turns were
`8087649fc285daa917cef1cd17fe0c71` and
`90924d45dbc248970e918dfeee78fcbd`. Their corrections exposed ownership,
proxy-rate-limit, service publication and shutdown errors; accepted follow-ups
and independent native source reviews cover the repaired boundaries. A timed
out Opus correction turn did not yield an accepted answer; its exact-session
successor `e1af6f2e8222018db862c10ff4cfd5fc` did. No reviewer consensus replaces
the remaining verification or constitutes final approval of later changes.

A further directory-identity question remains open. A controlled empty-directory
experiment reused the original inode on the first delete/recreate. Native's
canonical-path/device/inode tuple cannot distinguish that replacement between
commands. Existing no-retarget wording therefore overstates the guarantee.
Both Sol and Opus recommend retaining read-only tuple checks and explicitly
narrowing that guarantee, including the effect on saved-task resume. This is a
product decision awaiting the operator; the candidate does not claim the
finding resolved. No project metadata marker has been introduced.

The maintained `scripts/e2e_native_connect.py` exercises actual Gateway and
Native processes with two local embedded connectors and a bounded zero-cost
literal provider fixture. It covers token enrollment, workspace resolution,
stable-operation retries, result digests, restart/reconnection and cancellation
after workspace removal. It does not establish browser authorization, actual
Linux/macOS service operation, an installed provider, separate physical devices
or a Cloud MCP client. At this checkpoint its two initial runs failed before
any provider attempt: one controller expected JSON from a deliberately silent
token-file command; the next encountered a null workspace list. Both defects
were corrected, but original process-owner cleanup was not proved and their
private paths remain retained.

A corrected run completed with `native_connect_passed`, exactly three recorded
fixture attempts, two successful accepted-result tasks and one requested
cancellation. Native reported all three scopes empty and retained the original
worker-Wait records; controller cleanup was confirmed with no cleanup errors.
The private evidence directory remains retained. This run used source-built
candidates and the published SDK pin above. An independent controller review
then found two general proof gaps: the final attempt count was not constrained
to three after teardown, and a failure recording a newly started embedded
connector could bypass the pre-root cleanup gate. The observed successful
run's count remains three. Both gaps and a further missing-registry-evidence
case were repaired, with regressions that failed against the preceding code.
The final controller requires each attempted connector to have original-handle
or uncertain-start evidence before descendant cleanup, and checks exactly
three attempts after all joins. Independent native, Sol and Opus source reviews
cleared these controller corrections. A fresh actual-process run using the
final guard again reported `native_connect_passed`, exactly three attempts and
confirmed cleanup with no errors. Full immutable binding replay is checked
after restart and workspace removal.

The earlier full Go race gate failed on a TCP close-diagnostic race and a metric
test whose broad identity canary matched fixed metric vocabulary. Focused
regressions passed after correction; this does not relabel that failed gate.
The configured Python run executed 425 tests without skips and failed one live
controller summary assertion. Its focused 46-test file and an ordered 80-test
prefix subsequently passed; the original failure's root cause remains
unverified. The assertion was retained, with bounded diagnostic metadata added.
A subsequent configured run passed all 425 Python tests without skips in
97.048 seconds, plus harness, docs and pinned Ruff checks (103.438 seconds for
the four targets). It used the dedicated Native acceptance source explicitly.
That successful run does not establish the original failure's cause, and it
predates the controller repairs above.

Gateway's complete `make check` subsequently passed in **413.688 seconds** on
the final controller and source-`21b16ef9` diagram inputs, explicitly selecting
the dedicated Native acceptance checkout and `GOWORK=off`. It executed 434
Python tests without skips in 59.216 seconds, all configured Go race packages,
the tagged SDK race helper, formatting, vet, both lint scopes, build,
vulnerability, harness and docs checks. Lint reported zero issues. The scan
found zero reachable and zero imported-package vulnerabilities, with three
module-only findings remaining separate. Later prose-only reconciliation is
not relabeled as that invocation.

Native's complete Linux gate remains incomplete. Its fresh candidate builds,
static/harness/packaging checks, formatting, full vet, full lint and 80 tooling
regression checks passed. The aggregate command was interrupted with exit 143
during its full race stage; the last log write was approximately 900 seconds
after gate startup. The cause, original aggregate Wait and descendant cleanup
remain unverified. No timeout or load diagnosis is inferred from that timing;
the incomplete run and its paths are retained. Later Native Python, CLI/TUI and
vulnerability stages were not executed by that invocation.

Both final correction reviewers also found a Native Linux service-recovery
P2: deleting the owned unit before a failed manager reload can leave a stale
cache that every later command refuses. Their separate design challenge and
an independent native review recommend a bounded reload-only reconciliation,
without adopting, stopping or resetting an unverifiable cached unit. A
controlled systemd 255.4 probe started one owned throwaway `/usr/bin/false`
unit. After unlink it remained loaded and failed; one reload changed it to
not-found with empty fragment/drop-in paths while preserving failed state and
its exit status. All 11 original control commands joined, and cleanup of that
created probe was confirmed. This proves the observed OS property transition,
not the proposed Native repair, service lifecycle or provider closure. The
repair and its regression/review gates remain open at this checkpoint.

Unverified: new browser/headless Auth0 login, browserless token enrollment on the
deployed host, actual native service lifecycle, installed-provider execution,
two-device/multi-network recovery and Cloud-client acceptance for this extension.
The existing MVP evidence below retains its original scope and date.

## November 13 Home managed-service checkpoint

**Current MVP acceptance is supported within the recorded scopes.** Home passed actual persistent connector start,
authenticated SDK readiness, label-directed graceful stop with normal manager
exit0, plain restart to a distinct running subject, and authenticated readiness
after the original SSH owner exited. All three phase SSH owners and both SDK
children joined exit0. Remote control-command joins and cleanup gates are
reported by the reviewed, source-pinned controller; the selected full remote
control files were not independently recounted locally.
The installed plist remained present with its pinned content after installation
and throughout the later phases. The intended service remains installed.

The controller ran from the existing UID501/Background SSH context and explicitly
selected the GUI service domain. No physical Terminal or tmux session was used.
Each passive Delegate context inspection matched the existing isolated root and
opaque project bindings against unchanged connector configuration. Those bindings
stayed fixed; the controller's only Delegate operation was context inspection.
The manager snapshots
are dated service observations, not Native task-closure or direct child Mach
context evidence. Reboot, logout and automatic crash restart remain unproved.

After that lifecycle sequence completed, one new installed-Claude task passed
through Home's restarted service: read-only, 60 seconds, maximum one task and
one dispatch. The maintained public acceptance controller verified the accepted
60-byte result and SHA-256
`0a5e1e1790fb86338d8dbfb994edd97ddb75282431fd400ff9c87f763b553f3d`,
reported canonical public execution closure, and confirmed task/controller/helper
cleanup. This is actual installed-provider proof through the SDK, separate from
the earlier Cloud tasks and direct Native worker-Wait attestations. Advertised
provider authentication remains `unknown`. No provider task was dispatched during
the preceding service lifecycle/readiness sequence.

Independent Sol, Opus5.5 high and native reviews cleared the corrected service
and SDK source with no actionable P0/P1/P2 in the inspected scope. A missing-plist
verification P2 was reproduced before activation, corrected at preflight,
post-installation and every actual lifecycle-command boundary, then re-reviewed.
A separate private SDK capture P2 was corrected to use the maintained strict JSON
decoder and persist only selected readiness metadata. The old-function canary
failure is retained. Fourteen installer tests and eight SDK tests, lint,
formatting and source-only plans passed with original check-process joins.
Optional diagnostic/one-shot-observation limits remain recorded; no zero-defect
or release claim follows from these scoped reviews.

Private receipts are retained under `home-gui-ssh-connector-20261113`,
`home-sdk-readiness-root-20261113-{initial-start,restart}` and
`home-persistent-service-provider-20261113`; these contain the actual command,
source commitments and cleanup evidence. Local receipt-writing mistakes were
corrected against the same saved phase/task records without replaying a service
or provider action. The earlier physical-IP and Cloud checkpoints below retain
their original dates and limits. Final independent assessments cleared the
inspected code and current acceptance matrix. Root retains the reported
historical P3 uncertainties without claiming closure or deleting their paths;
see the [release assessment](release-assessment.md). Merge, issue closure and
release publication remain separate actions.

## November 13 physical IP migration checkpoint

**Not release-ready.** Office completed an operator-controlled network change.
The operator confirmed disconnecting the old connection before using an
alternate connection. A bounded TCP probe observed a changed Mac source IPv4
to the same numeric Gateway destination. Authenticated SDK capabilities remained
Office/acceptance, online and Delegate-ready, with the required provider/grants.
Provider authentication and execution readiness remained honestly `unknown`.

Separate strict audit captures proved a new authenticated WSS generation for
the same enrolled credential after the baseline cursor. Gateway's manager
incarnation, configuration, unit and audit owner stayed fixed. Independent
offline review validated all six retained segment copies: 1,201 before and
1,240 after records, with exact preserved prefixes and no retirement of the
selected new connection in that snapshot. All ten SSH/SDK/manager controls
joined naturally with exit0 and empty cleanup. Audit/metric sink failure counters
were zero. No provider task or service restart was part of this test.

The operator then confirmed restoring the original connection; a new joined
SDK observation confirmed Office routability afterward. Network selection is
operator-attested. These dated observations prove changed TCP source IPv4 plus
separate authenticated WSS reconnection; they do not establish per-flow public
WAN source addresses or lasting online status. The first independent offline
replay failed on a missing local import path before reading snapshots; adding
the existing scripts path allowed replay of the same retained bytes, without
repeating remote observations or changing their source.

Final acceptance review also identified actual backup rollback and stalled
wire-input expiry as distinct proof obligations. New local actual-process
rollback evidence and real-socket race tests passed, with independent Sol,
Opus5.5 high and native review finding no actionable P0/P1/P2 in this delta.
The complete frozen-source gate passed in 418.979 seconds: 421 Python tests
without skips, Go race packages, tagged SDK, formatting/vet/lint/build,
vulnerability, harness and docs checks. No reachable or imported-package
vulnerability was found; three module-only findings remain separate.
At that checkpoint, Home persistence and historical owner-proof obligations
remained open. The later Home checkpoint above closes the persistence gate while
preserving its existing Native runtime; the historical obligations remain open.

The first integrated gate on this additive proof failed a pre-existing CLI
fixture: its requested mode0644 became mode0600 under the runner's restrictive
umask. Production correctly accepted that private file. The fixture now applies
mode0644 explicitly; the same rejection test passed under umasks077 and022,
without changing input validation. That failed invocation also lacked the
Native acceptance-source environment, so its 370 Python tests with eight skipped
classes are not the complete harness proof. The successful rerun explicitly
selected dedicated Native `d24a2cc2` and retained all 387 source inputs unchanged.
This later prose-only reconciliation uses affected docs checks and does not
relabel the full gate's original inputs. The original failed gate remains retained.

## November 13 ChatGPT Cloud task checkpoint

**Not release-ready.** The operator connected another ChatGPT workspace and
provided its completed tool report for one Office/acceptance Claude probe.
The client retrieved `UE9ORw==`, reported whole-result verification and finished
with resolved delivery, terminal observation, a `registered-native` closure and
no remaining reservation. The earlier `possible_send` and `closure_unproven`
observations were intermediate states of that same operation.

Independent Native metadata matched the exact root, Gateway, operation and task,
committed publication/outcome and accepted four-byte PONG descriptor. Canonical
evidence reports a closed scope and qualified successful worker Wait0, observed
52.854297 seconds before the Native deadline. The existing helper, public status
and their sole SSH owner all joined exit0 with no cleanup faults. No new task or
provider execution was launched to verify this report.

A retained current audit snapshot contains 1,162 complete validated records.
The operation has one full-identity preparation and one admission reply;
completed controls are admit1, resolve1, status2, collect1 and result_chunk1,
with no cancel or admission recovery completion. Protected health reported zero
audit/metric failures. Selected PONG bytes and Mac user-path prefixes were absent.
The three metadata segments and their prefix lengths/digests were retained for
independent recomputation; this does not establish older retention or packet
history.

The reported base64 independently decodes to PONG and hashes to
`95784973cc639977bff93619700168505cb8f7855e44fa643d34622a43706c87`.
Root verified those reported bytes and the independent Native descriptor; it
did not retrieve Native payload bytes itself. The client identity is
operator-attested and no raw ChatGPT MCP transcript is available. The selected
interfaces do not expose the UI closure-reference digest; the separate outcome
evidence digest is not substituted for it. Advertised provider authentication
remains `unknown` and is separate from this successful execution.

This supplies the actual ChatGPT task category alongside the earlier Claude.ai
Cloud and SDK categories. Home persistence and final criterion reconciliation
were still open at this checkpoint; later Home and IP evidence is recorded above. Earlier dated
checkpoints retain their original evidence and limitations; current milestones
below reflect this later task proof.

## November 13 Office runtime and service checkpoint

**Not release-ready.** The selected isolated Office root completed a fresh,
same-binding Native runtime restart from an actually observed UID 501/Aqua
caller. Its original owner and daemon reached canonical closure. Replaying the
original startup reference returned the same successor, without another start.
Root/project identity and all 13 captured binding fields were preserved. The
successor's Mach context remains an inference from that caller; this operation
does not perform provider login.

The current Office connector then passed actual LaunchAgent initial start,
authenticated public HTTPS SDK readiness, label-directed SIGTERM with qualified
normal manager exit0, plain kickstart and a second authenticated SDK readiness
check. Each phase used fresh private receipts and verified source inputs. All
original SSH/SCP/tmux/native command handles joined, with no cleanup faults.
This proves the selected connector's lifecycle, not Native task closure.

Both SDK observations reported online and Delegate-ready, with the selected
Claude dispatch/read/cancel authority. Execution readiness remained `unknown`,
as the connector advertises provider authentication as `unknown`. These readiness
observations do not establish provider login.

A separate installed-Claude request through the new Office service then passed:
read-only, 60 seconds, maximum one task and exactly one dispatch. Its accepted
60-byte result was verified, canonical execution closure was confirmed, and task
and controller cleanup completed with joined helpers. The result SHA-256 is
`47f89580fe9690a68eb29ae27febb2f9ec8052ded2884c84e163db8696585a00`.
No provider login or credential copying was performed. This proves the tested
execution path; the exact historical authentication-failure mechanism remains
unverified. The temporary operator tmux server is setup infrastructure outside
the Gateway protocol. After the operator stopped it, a separate joined probe
observed no listener on that exact socket and then verified authenticated public
SDK routability for Office. It makes no claim about the former server process's
original Wait or birth identity.

The operator then ran the probe through the actual Claude.ai Cloud connector.
Its UI reported one preparation and dispatch, uncertain `possible_send` delivery,
resolution of the same operation, an accepted `PONG` and a `registered-native`
closure reference. A subsequent independent Native observation matched the exact
Office root, task, Gateway and operation. The retained read-only lifetime helper
confirmed a closed scope, provider start, committed publication and a
`registered-native` closure with `worker-wait` reference. Its qualified durable
worker Wait evidence records successful completion with exit0 before the Native
deadline. One public Native status call independently reported committed
publication and outcome, with matching accepted descriptors: `result.txt`, four
bytes and SHA-256
`95784973cc639977bff93619700168505cb8f7855e44fa643d34622a43706c87`.
That digest matches the UI and locally hashed `PONG`; this observer did not read
the accepted payload bytes or raw streams. Both Native control commands and
their original SSH owner joined exit0 with empty stderr and no cleanup faults.

The local verifier initially expected outcome verdict `accepted`; Native's
actual enum is `committed`. The original failed verifier receipt was preserved.
A corrected predicate reassessed the same saved metadata without another remote
call, replay or task. Six local tests passed, including rejected outcomes, wrong
identities/digests and unqualified Waits. This was a verification-predicate error,
not a Native execution failure. The helper's origin check is explicitly partial
Gateway/operation correlation. The selected interfaces do not expose the UI's
closure-reference digest, so that digest remains unverified; the separate outcome
evidence digest is not substituted for it. Provider, permission and budget remain
UI evidence in this observation, and advertised provider authentication remains
`unknown`.

A protected server-side read then validated 923 complete audit rows and one
full-identity preparation/admit match for that Cloud operation. Matched control
completions were `admit=1`, `resolve=1`, `status=2`, `collect=1` and
`result_chunk=1`, with no cancel completion in that dated read. The Cloud-recorded
principal differed from
the SDK-recorded principal; this is recorded correlation, not independent
issuer/subject mapping. Audit and metric failure counters were zero, selected
`PONG` bytes and the Mac user-path prefix were absent, and all read descriptors
and sockets closed. Audit is not authoritative task-outcome or closure evidence.
These dated observations do not establish packet history or segment retention;
there is no raw Cloud MCP transcript. Claude.ai Cloud, UI result retrieval,
independent Native metadata and audit correlation remain separate evidence
categories and do not establish ChatGPT Cloud task acceptance.

A fresh protected read after the Office SDK provider task validated 869 complete
audit records, exactly one full-identity prepare/admit match for that operation,
and zero audit/metric failures. The selected brief, result canary, current stored
access token and Mac user-path prefix were absent from that audit snapshot.
This comparison is not independent historical packet capture, and no fresh
metric-series scrape was performed by that command.

The LaunchAgent retains `RunAtLoad=true`, `KeepAlive=false`, `ExitTimeOut=0` and
`AbandonProcessGroup=true`. It survives SSH disconnection and is configured to
start at GUI login. Automatic crash restart and reboot/logout behavior were not
proved. Private log files were created exclusively with mode 0600 before startup;
no existing content was truncated.

Actual Sol, Opus5.5 high and native independent reviews cleared the inspected
service/SDK chain with no remaining actionable P0/P1/P2. Local controlled checks
passed: 19 service tests and 12 SDK tests, lint, formatting, ShellCheck and pure
plans, with unchanged tested inputs and joined check processes. A reconstructed
weak-validator counterexample failed both stop-I/O rejection assertions; the
unchanged corrected I/O passed them. This is a controlled counterexample, not
historical byte-identical source. The readiness rule now has one pure owner,
consumed by both local staging and remote stop I/O.

An earlier private runtime test depended on a missing report-manifest key. Its
final-fixture PASS claim was invalid. A genuine retained RED and corrected
ten-test GREEN now use an independently pinned original owner-source fixture;
the operational runtime sources did not change. An Opus collection also returned
accepted review bytes with an ancillary continuation-claim error. A later
canonical collection returned the identical accepted outcome without that error;
the original error and its unverified historical cause remain recorded.

At this earlier Office checkpoint, the Claude.ai UI screenshot established
OAuth, discovery, inventory and capabilities only. The company workspace's
policy blocked adding the ChatGPT connector there; another Cloud client or SDK
could not substitute for ChatGPT task proof. Later Claude.ai and ChatGPT tasks
and current-deployment provider fault checks passed as recorded above/below.
Home persistence and final integrated assessment were still open at that Office
checkpoint; later Home evidence is recorded above. Documentation CI is separate
from the passed runtime-source gate.
Separate Internet connections are operator-attested, not independently verified
packet paths. Both PRs remain draft and Issue #1 remains open.

## November 13 single-target holder source verification

The later source checkpoint
[`ed04ad99`](https://github.com/hishamkaram/delegation-layer-gateway/commit/ed04ad99a5d1cd9c96e74ce111fc89e0c24e5e91)
adds explicit one-or-two-device selection to the test connector holder. It does
not change Gateway/Native ownership or route to an unselected device. Actual
Sol (`bff73…`) and Opus5.5 (`e083…`) source reviews returned scoped GO with no
actionable P0–P3 in their inspected change. The reviewers did not run the full
gate or prove live single-device execution; those limits remain separate from
the subsequent check results.

| Check | Actual result | Scope |
| --- | --- | --- |
| `make check` | Exit0 in 361.808574690s; 411 Python tests, all Go race packages, tagged SDK helper, formatting, vet, lint, build, vulnerability, harness and docs checks passed. | All 384 frozen Gateway inputs stayed unchanged during the run and match committed `ed04ad99`. The invoked tool verifier checks the pinned Go 1.27.4 driver and compiler. Zero reachable/imported-package vulnerability findings; three module-only findings. |
| [Exact-head CI](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43390694188) | All three jobs passed: harness, Ubuntu 24.04 and macOS 15 runtime. | Exact head `ed04ad99`; no provider or Cloud-client acceptance is inferred. |
| Native prerequisite | Dedicated worktree remains at `d24a2cc2`, using Native's own harness; its [19-job CI](https://github.com/hishamkaram/delegation-layer/actions/runs/43260668961) passed. | The Gateway gate is not a fresh Native full-suite run. |

The retained full-gate receipt and output are
`.local/reviews/routing-audit-integration/holder-one-target-full-gate-20261113T0754Z-f6738b4d/receipt.json`
and sibling `output.log`; these private proof artifacts are not distributed with
the repository. Cloud Native assessment and audit proof are retained separately
as `claude-cloud-native-20261113T075949Z-b6e1fc47/local-assessment.json` and
`claude-cloud-audit-20261113T0803Z-4f5ab23e/result.json`.

This later engineering gate and scoped review do not close the live or release
gaps above. The earlier checkpoints below retain their original source, dates
and limitations; they are not relabeled as `ed04ad99` evidence.

## November 13 current-deployment provider fault checks

The unchanged, previously reviewed recovery and cancellation controllers ran
against the deployed Gateway correction `7061511`, Native `d24a2cc2` and one
explicit Home connector. Each request used installed `claude:print`, read-only
permission, a 60-second budget and maximum one task. Office's persistent
connector was not replaced.

Recovery passed: Native observed the same task running before Gateway stopped
and after the manager confirmed the old Gateway's normal exit0. The successor
passed authenticated readiness. An intentional duplicate dispatch preserved the
original operation/task identity; its accepted 11,952-byte result verified by
length, digest and canary. Qualified successful Native worker Wait0, closed
scope, service restoration and task/controller cleanup were confirmed. This
observed restart/retry window is not deterministic LLM timing or proof of actual
wire-level acknowledgment loss.

Cancellation then passed on a separate new task: provider activity was observed
before cancellation, Native matched the original user cancellation request and
reported requested termination, closed scope and qualified worker Wait with
exit1 before the deadline. Publication remained `unknown`; closure and requested
termination are not an accepted provider result. The task and controller cleaned
up. After both tasks closed, the original holder received `stop` through its
retained input; the selected connector, SSH owner and controller joined exit0
with confirmed cleanup. That connector shutdown alone is not task-closure proof.

The first read-only preflight stopped before any Native command or connector
because it incorrectly required the existing Delegate executable to be mode
0700. A metadata-only diagnostic established mode0755. The corrected exact-role
check preserved the installation, retained the failure and passed its regression
checks and a fresh preflight. No permissions were changed or paid task replayed.
Private receipts are retained under `home-one-target-20261113T080725Z-0da0fa20`.

## November 13 frozen-source verification

**Not release-ready.** Production correction
[`7061511`](https://github.com/hishamkaram/delegation-layer-gateway/commit/7061511844b82210e72de96c921d368c521edd28)
is committed and pushed. All 384 committed file contents match the frozen input
manifest used for the complete engineering gate. Independent Sol, Opus and native
reviews found no remaining actionable P0/P1/P2 in their inspected production scope.
That is a scoped review result, not a claim of zero defects.

| Check | Actual result | Scope |
| --- | --- | --- |
| `make check` | Exit0, 478.119s; no inputs changed during the run. 406 Python tests, all Go race packages, tagged SDK helper, formatting, vet, lint, build, vulnerability, harness and docs checks passed. | Pinned Go 1.27.4 and Python 3.12.13; `GOTOOLCHAIN=local`, `GOMAXPROCS=4`, `GOFLAGS=-p=4`. Zero reachable/imported-package vulnerabilities; three module-only findings. |
| [Exact-head CI](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43330190412) | All three jobs passed: harness, Ubuntu 24.04 and macOS 15 runtime. | Commit `7061511`; CI does not prove Cloud-client or installed-provider acceptance. |
| Fresh source builds | Two Linux and three Darwin compiler commands completed with original Wait0; source-before/after manifests matched. | Creator-owned Gateway, SDK client and Native candidates. Cross-builds are separate from native execution. |
| Current local process fixture | Four tasks; canonical closure, creator cleanup and all original process joins confirmed. | Actual Gateway/Delegate/supervisor/SDK processes with a controlled provider. |
| Current two-Mac fixture | Four tasks; both peers confirmed cleanup. Fourteen remote children, two SSH owners and seventeen outer children joined naturally with exit0. | Two physical Macs. Client response loss is simulated; installed provider, independent network paths and Cloud remain separate categories. |
| Actual producer through strict reader | Local: 301 complete records and three prepare/admit identity matches. Two-Mac: 341 records and four matches. | Correlation includes operation, principal, device and project. Qualified connection rows were observed; row counts do not prove paired connection closure or Native task success. |
| Native upstream and harness | Dedicated worktree remains clean at `d24a2cc2`, includes fetched main `68e572a1`, and retains its own engineering harness. | No further Native production change was needed for the Gateway correction. The fixture pinned 483 Python/data inputs, including 448 Native acceptance modules. |

The first two private fixture wrappers stopped before controller/SSH/task start:
they incorrectly required a top-level Native `scripts/__init__.py`. Clean Native
uses a namespace package there. The corrected wrapper records that absence,
retains all real harness inputs and uses new receipt/work directories. Its
filesystem regression failed before the fix and passed afterward. Those failed
preflight records remain failed; the fresh successful runs are separate evidence.

The private service-upgrade helper now checks the selected unit parent before
effects, immediately before stop and again before replacement. Eleven controlled
tests and the actual file-only preflight passed. Opus and an independent native
review cleared the corrected helper. The additional Sol continuation was refused
before task creation with `predecessor_session_handoff_failed`; its accepted
production review remains valid. Canonical collection subsequently completed the
release bookkeeping without changing that outcome. One exact continuation retry
completed its accepted review. Sol and Opus cleared the exact corrected upgrade
helper; the original refusal's underlying cause remains unverified.

The actual service upgrade then passed: the manager proved the old process's
normal exit0 before replacement, a new invocation started afterward, and public
system-TLS authentication and inventory checks passed. The same registry, TLS
configuration and device identities were retained. Both current Mac connectors
subsequently passed authenticated readiness. Protected metrics reported two
active connections, two registered/authorized devices and two repeat-generation
establishments, with zero audit or metric failures at that dated sample.

Home's new installed-Claude request passed through the upgraded service with a
verified 60-byte result and canonical execution closure. A separate same-task
Native observer confirmed committed publication, a closed scope and qualified
successful worker Wait with exit0 before the deadline. Office's separate new
request failed: the operation reached canonical Native closure without an
accepted result. Its controller and task cleanup were confirmed. A bounded public
Native status observation reports a rejected outcome with
`provider_authentication_failed`; why that execution context could not authenticate
remains unverified. No failed task was replayed. Both
finite connector holders later reported original connector/SSH Wait0 and clean
controller cleanup. These facts do not prove successful Office execution.

A subsequent protected read verified healthy sinks, zero active/WSS connections
after the finite holders closed, two registered/authorized devices and a
repeat-generation aggregate of two. The strict reader validated 704 complete
audit rows, including 122 after the pre-task cursor. Both new operation identities
had exactly one matched preparation and admit observation with positive duration
and frame lengths. Fixed metric labels passed; selected brief/path canaries and
stored token values were absent. The token comparison concerns the retained file
values, not independently captured historical request bytes. The Office control
observations do not establish provider success.

GUI-qualified Mac service activation and an actual ChatGPT Cloud task remain
open. The earlier real-provider results below retain their exact baseline scope.
Both PRs stay draft and Issue #1 stays open.

The earlier dated sections below preserve their original evidence and limitations.

## November 12 Office and audit correction checkpoint

**Not release-ready.** Office's authorized isolated Native root now passed the
same-binding migration/restart/replay checks without replacing its original root
or project. A fresh installed-Claude task through authenticated public MCP passed:
one read-only, 60-second/max-one request produced an accepted 60-byte result whose
length and digest verified. Canonical successful worker Wait, task closure and
controller cleanup were confirmed. Both temporary connector processes and their
original SSH owners subsequently joined exit0. Together with Home's result below,
this proves the installed provider on both physical Macs through the SDK client.
It does not prove ChatGPT Cloud task execution or installed-provider fault recovery.

A separate installed-provider recovery run on the deployed `8610c6c`/`d24a2cc2`
baseline then passed. One read-only, 60-second/max-one Home task showed real
provider activity before Gateway stopped, and the same Native task remained
running after the manager confirmed the old Gateway's normal exit. Following
restart and authenticated readiness, one intentional duplicate retained the same
operation and task identities. The 11,952-byte accepted result verified by length,
digest and canary, followed by qualified successful Native worker Wait. Task and
controller cleanup passed; both temporary connectors and original SSH owners
joined exit0. This proves the observed restart/retry window, not deterministic
LLM timing or the new audit revision. Early completion would remain inconclusive.

The operator confirmed that the devices use separate Internet connections. That
is operator attestation, separate from the retained two-device process evidence.
The GUI-qualified Mac service setup and final Cloud task test still require live
qualification; a differently named tmux socket did not establish an Aqua manager.

An independent audit check exposed an original Issue #1 section 6 P2: healthy
sinks and 400 retained audit rows did not provide required operation correlation
or transport measurements. Sol and Opus reviewed a bounded correction preserving
Registry, transport and Native ownership. The working change adds typed producers,
strict metadata validation, current-owner gauges and fixed-label measurements.
A real server regression first failed with zero correlated preparation/completion
rows, then passed through real SQLite, JWT/JWKS, TLS/WSS and SDK composition. It
checks exact peer-frame lengths, one actual dispatch, a separate cached retry,
revoked-grant denial, privacy and healthy sinks. Focused race checks are evidence
for their scope; the complete changed-source gate, independent final code reviews
and fresh live audit proof remain required before this P2 is closed.

Review also found and corrected audit completion masking a later finalization
failure. An isolated controlled counterfactual retained the old condition and
failed the new regression; the corrected actual server test passed under `-race`.
The strict live-test audit reader also needs the additive schema; its repair and
negative-schema tests remain part of the same delivery gate.

The first complete engineering gate for that audit image passed in 381.891s with
unchanged inputs: 406 Python tests, all Go race packages, tagged SDK helper,
formatting, lint, vet, build, vulnerability, harness and documentation checks.
There were zero reachable/imported-package vulnerability findings; three
module-only findings remained. Independent reviews then found later acceptance
failures still masked by an inner control helper, queued work falsely described
as unsent, and missing resource-denial accounting for authenticated HTTP 413.
Actual regressions reproduced these cases; corrected focused checks passed.
The administrative consumer boundary received the same correction.

A separate availability regression proved six rejected requests waiting on a
held audit owner outside admission. Both reviewers approved fixed counter-only
pre-admission accounting, separate from durable events. Its regression now
returns all six 403/503 responses while the audit remains held; a real loopback
HTTP/2 test checks the origin rejection and unchanged audit baseline. These
corrections require another integrated source gate and final correction review;
the earlier passing gate does not prove their postimage.

A final comparison with the original issue also identified the missing distinction
between initial connections and reconnects in metrics. The correction derives a
fixed aggregate from validated established events and Registry's existing durable
per-device connection counter. It creates no new device history or authority.
Repeat-generation establishment does not prove an earlier handshake succeeded.
Its regression, integrated gate and fresh producer proof are part of the same
remaining verification gate.

Sol's final source review additionally identified missing denial producers at
later preparation/dispatch Registry checks and public inventory authorization.
Real SQLite and SDK regressions reproduced both omissions. The corrections reuse
the sole-cause classifier and principal-only denial metadata, preserve original
errors and send ordering, and keep mixed operational faults out of denial counts.
These later fixes also require the final frozen-source gate and review.

## November 12 deployed baseline checkpoint

**Not release-ready.** The current production-source candidates are Gateway
`8610c6c` and Native `d24a2cc2`. Their respective
[Gateway CI](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43219879990)
and [Native CI](https://github.com/hishamkaram/delegation-layer/actions/runs/43260668961)
passed all 3 and all 19 jobs respectively. Native includes upstream `68e572a1` and
uses its own harness in a dedicated integration worktree. Later operational
acceptance results below do not replace or broaden those CI results.

| Evidence category | Observed result | Scope and remaining proof |
| --- | --- | --- |
| Current local real-process fixtures | Passed in 154.896s with creator cleanup and original command joins confirmed. | Gateway, Native, Pueue and SDK processes are real; the provider is a controlled fixture. |
| Current two-Mac fixtures | Passed in 152.661s: four tasks, explicit routing and denials, result verification, overlap, cancellation, Gateway restart, reconnection and revocation. Both SSH owners and fourteen remote children joined. | Two physical devices are proved. Client response loss was simulated. Installed-provider recovery and independent underlying networks are separate evidence categories. |
| Home Native transition | The authorized isolated root completed bundled-pair migration, exact predecessor closure, same-binding runtime restart and completed same-reference replay. Root/project identities were preserved; original commands joined. | Default installations and provider accounts were preserved. Office's selected-state transition remains open. |
| Home installed Claude | One new read-only, 60-second/max-one task through authenticated public MCP produced a verified accepted 60-byte result. Canonical execution closure, successful native worker Wait and controller cleanup were confirmed. | This proves the installed provider on Home through the SDK client. It does not prove Office, ChatGPT Cloud task execution or provider fault recovery. |
| Real-provider cancellation | A fresh corrected automated run passed: one dispatch, running provider activity, exact matched user cancellation, requested termination after 1.031443s, and qualified worker Wait 48.598422s before the deadline. All 9 SDK, 4 SSH and 4 remote Native children joined naturally; task and controller cleanup were confirmed. | The earlier automated command remains failed because its per-request annotation was absent. Its later same-task composite proof is separate from this fresh successful run. No failed task was replayed or assigned another cancellation identity. |
| Linux persistence | The original foreground process joined exit0 before the enabled user service started. Authenticated MCP passed. A controlled service stop reported normal exit0, followed by restart and another authenticated inventory check. | This is qualified systemd process-exit/readiness evidence. It does not establish Native task closure or Mac service behavior. |
| Cloud and Mac operation | Earlier actual ChatGPT Cloud OAuth, discovery and inventory worked. Both Mac service definitions passed installed plist validation. A fully joined read-only probe confirmed that Home's existing tmux server has the Background manager context. | Cloud task execution, Mac service activation/clean exit, Office installed-provider execution and distinct underlying networks remain unverified. Home's tmux probe correctly refused GUI qualification; working Claude execution does not establish the GUI manager namespace. |

The cancellation failure exposed a sequencing error in the private acceptance
checker. Native's guardian owns lifetime termination and worker-Wait evidence.
Its per-request stop annotation has a separate maintenance writer. Passive
helper reads and guarded Gateway status do not materialize that annotation.
Ordinary Native status can do so after its ended-row, identity and closure
checks; it is maintenance-capable. A successful status observation may also
carry domain guidance such as `task_interrupted`, so an operational error must
be distinguished from that guidance. The subsequent strict helper proof keeps
the original request ID, user cause, requested termination, qualified Wait and
before-deadline timestamp checks. See Native's
[annotation writer](https://github.com/hishamkaram/delegation-layer/blob/d24a2cc2d568d1327c58e6520f6e48fb50d0606a/internal/tasklifecycle/stop_observation.go#L52)
and [status projection](https://github.com/hishamkaram/delegation-layer/blob/d24a2cc2d568d1327c58e6520f6e48fb50d0606a/internal/app/task_observation_projection.go#L47).

Independent correction reviews closed the inspected observer-locator,
timestamp-precision, cleanup-order and annotation-sequence findings. The
corrected remote projection was also verified on the same already-closed task
before the fresh cancellation run. Those scoped verdicts are not whole-system
or release approval. GUI service startup and exit qualification remain open.

Earlier failed builds, placement checks, provider attempts and cleanup gaps
remain retained. In particular, an earlier connector controller's exact children
have closure proof while its historical remote parent Wait remains unverified.
Later clean owners do not close that historical gap. No original failed
provider task was replayed, and no failed record was replaced with a pass.

The dated sections below retain their original revision and evidence scope.
Current status and open acceptance gates are also tracked in
[Issue #1](https://github.com/hishamkaram/delegation-layer-gateway/issues/1),
[Gateway PR #2](https://github.com/hishamkaram/delegation-layer-gateway/pull/2)
and [Native PR #179](https://github.com/hishamkaram/delegation-layer/pull/179).
The existing diagrams retain the same execution, routing and persistence
owners; these operational checks add no task-state authority or topology.

## Earlier November 12 upstream integration checkpoint

The dedicated Native integration worktree now includes upstream main
`68e572a1` ([PR #180](https://github.com/hishamkaram/delegation-layer/pull/180)).
That change adds versioned provider authentication diagnostics and scheduler
repairs. Gateway's acceptance capture retains only the closed diagnostic
values `provider_output_rejected`, `collect` and
`run_native_provider_login`; arbitrary messages, paths and credentials remain
excluded. The eight capture tests and configured Ruff checks passed.

Read-only checks of the same installed Claude CLI on the home Mac reported
logged out under SSH and logged in under its existing tmux context, including
when using the same saved environment values. This establishes a native process
context dependency. The exact macOS authentication mechanism is unverified;
the upstream diagnostic change does not repair that execution context.

The Native runtime-restart repair remains under integration review and testing.
Its focused regressions are not a completed platform gate or live provider
proof. The original rejected provider attempt remains rejected and will not be
replayed. A new, explicitly selected home-device request must produce a verified
accepted result before installed-provider acceptance can be claimed. Existing
Mac installations and provider credentials remain unchanged at this checkpoint.

The dated evidence below retains its original scope and revision. None of the
upstream merge, diagnostic tests or read-only authentication checks establishes
successful provider execution through ChatGPT Cloud.

## Reconnect retirement correction

A required Go race run failed while waiting for a second device generation.
Bounded failure diagnostics later reproduced the failure after successful TLS
and WebSocket upgrade, before routing reconciliation. The precise terminal
close error in those runs remains unverified.

A separate deterministic regression uses an actual enrolled TLS/WebSocket
connection whose TCP close completes and reports an injected diagnostic.
Transport's `Client.Close` joins its session before returning that diagnostic.
Connector previously returned from its fence without retiring the old socket;
every later census retried the same retained error. The regression failed at
the second census before the correction. Connector now joins the old intake
and retires its socket before reporting the initial cleanup error. A fresh
census can proceed; the original transport diagnostic is preserved.

The complete affected-package race command passed after this correction:

```sh
go test -race -count=1 -timeout=30m ./internal/connector ./internal/deviceruntime -v
```

Package durations were **47.243s** and **24.769s**. The real-TCP regression and
the regular/recovery-only reconnect checks passed, including authoritative ACK
readiness after reconnection. Scoped lint reported zero issues.

The fresh complete `make check` then passed in **727.275 seconds**, with pinned
Go 1.27.4, `GOTOOLCHAIN=local`, `GOMAXPROCS=4`, `GOFLAGS=-p=4` and the dedicated
Native contract worktree selected explicitly. This includes 398 Python tests,
harness/docs checks, formatting, vet, both lint scopes, all Go race packages,
the tagged MCP helper, build and vulnerability analysis. The scan found zero
affected or imported-package vulnerabilities and three module-only findings
outside reachable code. These are current local Linux results, not final-head
CI, native macOS or live provider acceptance.

Actual Sol and Opus correction reviews found no P0/P1/P2 in their inspected
Gateway scope. Opus noted optional coverage/diagnostic improvements, including
a combined live-intake/close-error case that the new regression does not
exercise. Earlier failed runs remain failed; the current Native shutdown
recovery correction and complete-system live proof remain separate open gates.

## Current live checkpoint and write-lifetime repair

On November 11, actual ChatGPT Cloud authentication, tool discovery and device
inventory succeeded. The client displayed both registered devices as offline
and not ready; Gateway audit recorded the matching inventory response at
`2026-11-11T18:38:29Z`. This establishes Cloud inventory only. No Cloud provider
request was demonstrated.

Both physical Macs enrolled real device credentials against the retained live
registry, using separate authorized Native test roots. Enrollment required
correcting the operator's device CA validity: a 30-day CA could not issue the
configured 30-day leaf. The same CA key/subject and original enrollment intent
were retained; no registry reset or replacement device identity was used.

On November 12, a second client using the official Go MCP SDK authenticated
through system-trusted public HTTPS and Auth0. It saw zero devices before its
explicit grants and exactly two afterward. Revoking that dedicated test
principal caused HTTP 401; restoring it permitted authenticated inventory again.
The original ChatGPT principal was unchanged. These checks launched no provider
tasks. Separate device-listener reachability, readiness, installed-provider
execution and different underlying networks remain unverified at this checkpoint.

The [CI run for `107c948`](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43077815209)
passed Linux and harness jobs but failed a macOS recovery test with
`device_offline`. Investigation found a separate concrete transport lifetime
defect: a peer reply could release `Reservation.Await` before the originating
WebSocket write returned. Cancelling the caller afterward could close that
connection. A real TLS/WebSocket regression reproduced premature completion on
the old implementation. The repair joins the write before returning a completed
response and preserves cancellation and session-teardown precedence. Its exact
role in that CI failure remains unverified.

Five focused transport race cases passed in **11.502 seconds** including the
runner. The instance lease tests passed under both `umask 077` and `022`. Their
invalid-permission fixture now explicitly sets 0644 before rejection, then 0600
before the independent symlink check; production permission rules are unchanged.
An integrated Go run retained a failure from that fixture before its correction.
All other race packages passed there with unchanged production inputs. The
current remaining Go targets passed in **112.533 seconds**:

```sh
GOMAXPROCS=4 GOFLAGS=-p=2 make fmt-check vet lint test-e2e-helper build vuln
```

This is composite local evidence, not a fresh successful `make check`. Both lint
scopes reported zero issues and tagged vulnerability analysis reported no
affected or imported-package vulnerabilities. Fresh final-head native-platform
CI and live acceptance remain required.

The new [connector hold controller](remote-fixtures.md#already-enrolled-connector-hold)
has separate source-backed review and fault tests. Independent review found
lost account environment, sibling cleanup skipped after stdin-close failure,
and potentially blocking controller stdout. All three paths were corrected.
The affected 173-test invocation retained one failure and two errors: a missing
test interruption owner and two wall-time failures. The fixture was corrected;
all three exact cases then passed in **9.124 seconds** with timing assertions
unchanged. A final publication-watchdog scope correction passed its focused
case in **3.717 seconds**. Further correction tests cover bidirectional bootstrap
mode agreement, final receipt attempts after observation/release faults and
bounded Native Wait after poll/signal faults. All eight focused cases passed in
**10.756 seconds** after source-backed failures were retained.

The final configured Python, Ruff, harness and documentation scope then passed
with unchanged inputs in **136.618 seconds**: **397 tests, zero skips**, taking
131.713 seconds for unittest itself:

```sh
DELEGATE_ACCEPTANCE_REPOSITORY=/absolute/dedicated/native-worktree \
  make test-tooling lint-python verify-harness check-docs
```

Native prerequisite source was `ad255598`. Eight negative harness fixtures and
all six diagram bindings passed. Actual Sol and Opus 5.5 correction reviews
closed the three cleanup findings and found no remaining P0/P1/P2 in the bounded
source scope. An inaccurate test comment about suppressed heartbeats was also
corrected to state the delayed-heartbeat and raw-write assumptions explicitly.
Fresh native CI remains a separate gate. Read-only SSH checks verified both provider
CLIs are visible in each Mac's actual account environment. Both Macs reached
the device TCP listener over the private overlay, while the configured public
port timed out. TLS/WSS, provider authentication and different WANs are not
established by those TCP and PATH checks.

The component and operation-safety diagrams keep their current owners and
connections. The write join and acceptance process owner add no execution or
persistence authority; no topology change requires regenerated artifacts.

## Public proxy discovery correction

An actual ChatGPT connection completed authentication but reported action
discovery failure. Its HTTP method, protocol version and response status remain
unverified. A focused regression independently reproduced HTTP 403 with the
documented TLS loopback upstream and public Host: the SDK's default loopback-host
heuristic conflicted with Gateway's existing exact Host/Origin guard. A separate
baseline request proved that a headerless two-item read-only batch executed two
tools under one HTTP admission. Neither experiment uniquely attributes the
reported Cloud failure.

The correction keeps TLS/Host/Origin checks in server composition, disables the
conflicting SDK heuristic, supports the three modern versions documented in
[architecture](architecture.md#connectivity-and-identity), and rejects batches
after authentication and HTTP rate admission. Seven focused race tests passed
in **14.935 seconds**, covering initialization/discovery, legacy headers, batch
rejection with zero tool executions, invalid non-JSON prefixes, and exact/overflow body limits. Their test
authentication is an opaque fixture token. A separate composed-server race test
passed in **9.062 seconds** using verified public-host TLS, a signed JWT and JWKS
retrieval. It also checks forbidden Host/Origin before key retrieval, absent and
invalid bearer tokens, and plaintext HTTP rejection.

The corrected local Go gate passed in **697.331 seconds** with Go 1.27.4,
`GOTOOLCHAIN=local`, `GOMAXPROCS=2` and `GOFLAGS=-p=1`:

```sh
make fmt-check vet lint test-race test-e2e-helper build vuln
```

Both lint scopes reported zero issues. The full race suite, tagged helper and
build passed. Vulnerability analysis found zero affected or imported-package
vulnerabilities; three module-level findings were outside the reachable code.
Only architecture/verification prose changed during that invocation; all Go,
test, fixture, dependency and compiler inputs were unchanged.

The first `make check` attempt failed on an unchecked type assertion in the new
test hook. That assertion was corrected. Its Python invocation also omitted the
Native harness prerequisite, so eight skips did not satisfy that gate. The
corrected invocation passed **363 tests without skips** in **70.580 seconds**
(71.085 seconds including the runner), with unchanged inputs:

```sh
DELEGATE_ACCEPTANCE_REPOSITORY="$PWD/.ci-native" make test-tooling
```

The earlier invocation's Ruff checks passed with unchanged Python/tool inputs.
Documentation/harness validation remains required on the final text.
Sol, Opus 5.5 and the independent native reviewer inspected the production
correction. Both named reviewers inspected the final fixes and reported no
remaining actionable P0–P3 within this correction's scope.

These were local engineering/protocol/security results. At that checkpoint,
native-platform CI, deployment and an actual ChatGPT retry remained separate
gates; the current checkpoint above records later evidence. The component/operation
diagrams retain the same owners and connections; no execution, persistence or
recovery boundary changes in this correction.

## Earlier integrated verification

The configured Linux `make check` passed in **439.666 seconds** before the
first PR CI run, with unchanged recorded inputs during that invocation.
Subsequent documentation/harness checks passed in **2.004 seconds** before
candidate `352d156` was published. The compiler was Go 1.27.4 with
`GOTOOLCHAIN=local`, `GOMAXPROCS=2`, `GOFLAGS=-p=2` and the pinned Native
acceptance checkout. The full-gate command was:

```sh
DELEGATE_ACCEPTANCE_REPOSITORY="$PWD/.ci-native" GOFLAGS=-p=2 make check
```

It executed **338 Python tests without skips**, pinned Ruff, harness rejection
fixtures, six diagram bindings, formatting, both Go vet/lint scopes, the full
Go race suite, tagged MCP helper race tests, build and tagged vulnerability
analysis. Both Go lint scopes reported zero issues. The compiler was selected
explicitly on `PATH` with matching `GOROOT`; an ambient compiler is not proof.

The first [Gateway PR CI run](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43045202667)
passed its harness and Linux runtime jobs, but failed the macOS harness self-test
before runtime checks. Temporary paths used lexical `/var/...` while resolved
references used physical `/private/var/...`; valid links were falsely rejected.
The correction canonicalizes repository and temporary fixture roots and retains
physical source/destination containment. Four added tests reproduce the alias
case and reject external sources and targets. All eight original negative
fixtures remain. After that change, the invalidated Python/docs scope
`make test-tooling lint-python verify-harness check-docs` passed in **79.887
seconds**, including **342 tests without skips** in 70.709 seconds. Go, module,
compiler, build and runtime fixture inputs were unchanged and their prior results
are retained. A subsequent explicit canonical-root precondition adds one focused
regression; all five harness tests passed in 1.211 seconds, with the eight
negative fixtures and docs/binding checks still passing. That fifth test was not
part of the earlier 342-test invocation. The corrected native macOS result is a
separate CI gate; see the
[PR checks](https://github.com/hishamkaram/delegation-layer-gateway/pull/2/checks).
The earlier Linux gate alone does not establish that portability correction.

The [second CI run](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43048606085)
again passed Linux. macOS passed the repaired validator, then reported 14 Python
failures, 33 errors and three skips across 343 tests. Valid test fixtures still
supplied lexical temporary paths to strict canonical-path contracts. Their
creators now canonicalize valid roots before deriving configs, receipts,
manifests and preferred bundles. Deliberate invalid aliases and all identity,
mutation and finite-deadline rejection assertions remain unchanged. Production
path validation was not relaxed. Three additional regressions reproduce the
alias-parent cases with real filesystem symlinks on Linux.

That run also exposed a channel test's throughput assumption: a finite 8 MiB
producer was expected to drain within a five-second join. The log established
join expiry and unverified cleanup, not a stalled production drain. The repaired
fixture uses 131,076 bytes and requires at least three positive bounded drains,
continued capture after the protocol fault, exact byte totals, EOF and natural
Wait with exit zero. A separate parser boundary accepts exactly 4 MiB of valid
frames and rejects byte 4,194,305 as `output_byte_limit`. No production pump,
Native receipt, timeout or assertion was weakened.

After those test-only corrections, all **347 Python tests passed without skips**
under an actual symlinked temporary parent on Linux in **35.470 seconds**
(**36.375 seconds** including the controlled runner). Native's maintained
directory owner confirmed cleanup of that run. Ruff/harness/docs and all six
bindings then passed in **2.515 seconds**. This is integrated alias-path and
bounded-drain evidence; corrected native macOS CI remains a separate gate.

The [third CI run](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43053460392)
passed Linux and the harness job. macOS ran 347 Python tests in 21.761 seconds
and reported two errors in diagram-renderer descendant cleanup and three skips.
The earlier path/channel failures did not recur. Process-group permission denial
(`EPERM`) escaped the renderer cleanup and its test finalizers. This run remains
failed; it did not reach the macOS Go checks. The nonverbose summary does not
identify the skipped cases, so their identities are not asserted here.

The renderer correction retains the direct child unreaped until the final
process-group signal. Linux uses nonreaping `waitid`; Darwin uses kqueue with
explicit fast-exit registration handling. The standalone contributor process
owns the SIGCHLD policy, captures through private temporary files, and enters
cleanup once. A separate five-second cleanup deadline includes TERM, the
one-second grace, KILL, exact Wait and passive group-absence observation. The
uniform grace adds about one second per command, including normal exit. Group
mutation is forbidden after Wait, group ESRCH or identity loss. A prior EPERM
is resolved only by exact Wait plus ESRCH; persistent permission denial remains
unknown closure. This does not contain descendants deliberately escaping with
`setsid`, and changes no Gateway or Delegate task ownership.

The focused command passed **25 tests in 11.226 seconds** on Linux:

```sh
PYTHONPATH="$PWD/scripts" python3 -m unittest scripts/test_render_diagrams.py -v
```

The same frozen source pair then passed all **25 tests without skips in 9.571
seconds** on an authorized physical Mac, Python 3.12.11 / Darwin 27.2. Its SSH
process returned zero and the test-owned directory cleanup was confirmed. This
includes real stubborn descendants, Start interruption, termination and text
behavior, alongside deterministic identity-loss/error/order regressions. This
Mac result is distinct from the separate GitHub macOS 15 gate.

The affected integrated command passed all **361 Python tests without skips in
66.108 seconds**, plus Ruff, harness and six diagram bindings in **73.718 seconds**
total:

```sh
DELEGATE_ACCEPTANCE_REPOSITORY="$PWD/.ci-native" GOFLAGS=-p=2 \
  make test-tooling lint-python verify-harness check-docs
```

Code, tests and fixtures stayed unchanged during that invocation; two documentation
files changed. The runtime result is retained for that unchanged source scope,
while documentation checks are rerun after prose reconciliation. The earlier Go
checks cover unchanged Go inputs. Fresh complete CI results belong to the
[PR checks](https://github.com/hishamkaram/delegation-layer-gateway/pull/2/checks).

After the failure-retention correction, the final focused module passed **27 tests
in 11.042 seconds** on Linux, then **27 tests without skips in 9.542 seconds** on
the same physical Mac with confirmed cleanup and SSH exit zero. The final
`make test-tooling lint-python` with the pinned Native source passed all **363
Python tests without skips in 58.540 seconds**, plus lint/format in **60.177
seconds** total. Its recorded inputs stayed unchanged and its actual Wait returned
zero. These results supersede the earlier 25/361-test scopes for the corrected
test file; the renderer helper stayed unchanged.

The [fourth CI run](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/43062276506)
on `4355161` passed harness and Linux. macOS passed its 363-test Python invocation
in 31.560 seconds with three existing skips, both Go lint scopes with zero issues,
and then failed Go race tests in admin API, CLI and server fixtures. The CLI
errors showed Unix socket paths lengthened by `t.TempDir()` test names and the
ambient macOS temporary prefix. The shared server/admin fixture setup used the
same pattern. The run remains failed; the renderer failure did not recur.

The correction changes test fixtures only: one shared
`testsupport.PrivateSocketDirectory` creates a random mode-0700 directory under
physical `/tmp`, independently of test-name length and `TMPDIR`. Existing
listener/store joins run before successful directory removal. Failed tests retain
the directory and report its locator. Two shared fixture roots and nine CLI bind
roots use it. Insecure-parent, cancelled/missing-socket inputs and all existing
assertions remain unchanged; production socket validation is untouched. New
regressions prove the overlong-path counterexample, real short-path binding,
canonical/private location, success removal and retained evidence from an exactly
joined intentional-failure child that creates only ordinary files.

Focused Linux race results on Go 1.27.4 were admin API **9.343 seconds**, CLI
**8.621 seconds** and server **17.902 seconds**. The final testsupport race run
passed in **1.411 seconds**. Commands used `go test -race -count=1` for the
affected packages with `GOTOOLCHAIN=local`, `GOMAXPROCS=2` and `GOFLAGS=-p=2`.
Full `make fmt-check vet lint`, including both tagged-helper scopes, passed in
**12.989 seconds** with unchanged
recorded inputs. A preceding invocation failed in **42.014 seconds** on a new
test's shadowed error variable; renaming it fixed the cause without changing the
lint rule or assertion.

Actual Darwin arm64 execution then reproduced the original CLI fixture's
`bind: invalid argument` using its `4355161` test preimage. All four corrected
package binaries (testsupport, admin API, CLI and server) passed without skips.
All five child Waits completed (the preimage intentionally exited one), SSH Wait
returned zero, source inputs stayed unchanged and the owned directory cleanup
was confirmed. The remote cases took **6.038 seconds**, or **40.813 seconds**
including candidate transfer and SSH. These were owned Go 1.27.4 binaries built
on Linux for Darwin arm64 with `CGO_ENABLED=0`, then executed on the physical Mac
(Darwin 27.2). This proves native non-race execution, not a native compiler build
or the required GitHub macOS 15 race gate. Current CI results remain linked in the
PR checks.

The preceding final invocation failed in **56.921 seconds** on unchanged inputs:
one of 335 tests incorrectly assumed a timeout-test helper would remain alive
until an assertion after another child's Wait. Its three-second self-exit could
win that race. An isolated preimage counterexample reproduced the assertion
failure and observed natural exit 17. That separate observation does not supply
the original failed run's unrecorded exit code. The repair holds Native's release
gate through both Wait attempts, preserves the unresolved-owner and zero-signal
assertions, then releases and joins both children. The failed invocation remains
failed evidence; the passing invocation followed this concrete fixture repair.

The earlier 383.775-second gate remains historical evidence. Two Python files
changed during that earlier run, so it was followed by a scoped 322-test rerun;
it is superseded by the unchanged-input final invocation above.

Govulncheck reported zero reachable vulnerabilities and zero additional
vulnerabilities in imported packages. Its verbose module-only results were
[GO-2026-6866](https://pkg.go.dev/vuln/GO-2026-6866) and
[GO-2026-6860](https://pkg.go.dev/vuln/GO-2026-6860) in `golang.org/x/net` HTML
rendering, and [GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932) in
`golang.org/x/crypto/openpgp`. Those affected packages are not imported by this
candidate according to that scan. This is scoped static analysis, not a claim
that all required modules are free of advisories or the system is defect-free.

The latest physical two-Mac fixture passed in **119.661 seconds**, with unchanged
inputs and confirmed cleanup. It adds simulated dispatch HTTP-response loss
before delivery to the MCP SDK, then proves the same-operation retry does not
create another execution. It also confirms a fresh matching verified-credential
registration rejection after explicit revoke. All 14 remote process waits and
two SSH waits completed naturally with exit zero. The response-discarding client
intentionally returned exit one; that is the injected loss signal, not a service
failure. Installed-provider, public HTTPS/Auth0, different-WAN and actual ChatGPT
Cloud acceptance remain unverified. Final named Sol/Opus correction reviews
closed their known findings in the inspected scope; no release readiness is
claimed.

The preceding response-loss run failed after **97.241 seconds** because its
assertion required a resolved delivery state while the original task was still
running. The actual Registry contract permits `possible_send/existing` then
`resolved/terminal`; identity checks and rejection of prepared, unknown, refused
and impossible pairs remain required before retry. The corrected test preserves
those negative cases and uses both legal running and terminal observations.
The failed run remains failed evidence with confirmed cleanup. The preceding
**114.132-second** run remains valid evidence for the fresh credential denial,
but did not inject HTTP-response loss.

## Final independent correction reviews

Actual Sol and Claude Opus 5.5 high-effort exact-session reviews examined the
integrated corrections and challenged their failure paths. Both independently
found one P2: observation-only recovery could cancel the original task after an
observation failure or interrupt. Explicit construction-time cancellation intent
now permits cleanup mutation only for the original provider run and explicit
`resume --cancel`. Failure and interruption regressions require zero observation
mutations; cancellation retries retain the original identities. Both named
reviewers and the independent security reviewer closed this finding.

The final named correction tasks were Sol
`e988fa4b5234c5906ea381dcb189d010` and Opus
`8b6584ea0615b9f682f9d57745239934`. Their committed payloads were read completely
after checking the returned path, regular-file type, byte length and SHA-256.
They accepted the lost-response legal-state correction, deterministic timeout
fixture, public prepare allowlist, idempotent Native import setup and the Native
caller-brief classification repair. Caller file-I/O failures match dispatch's
existing validation classification; the canonical and plugin guides document
that this does not imply malformed contents. The conservative summary-write gap
after lease release is documented and cannot establish missing closure proof.

The macOS root correction and explicit helper precondition subsequently received
exact-session correction reviews from Sol `f901200ba2ad5a4244edad7d14c13a54` and
Opus `c29c6157c960050d00b2bae5c683bc4e`. Both closed the precondition finding and
reported no current actionable P0/P1/P2 in that inspected correction. The
independent containment review also accepted the root/destination safeguards.

The subsequent six-file test-fixture correction received exact-session reviews
from Sol `a072722ac29e25ea61e5cf9d166a77a5` and Opus
`c5fb5a3664f2b2eeb61cbd26440cf4a4`. Both reviewed the six-file correction within their stated scopes and
reported no current actionable P0/P1/P2 in that correction. They confirmed that
invalid path cases remain invalid and the channel's independent byte, drain,
fault and cleanup oracles are preserved. Neither review executed the tests or
established corrected native macOS CI.

The renderer correction then received actual-code reviews from Sol
`9ddd9d3e46207cfdfcd98fff71e05800` and Opus
`5c87f3adf95f3b3d9fe8028711570330`, plus an independent native reviewer. Both
named reviewers closed the two renderer P2s and found no actionable P0/P1/P2 in
the frozen pair. Their full committed payloads were validated and read. Sol also
identified a lower-severity test failure path that deleted unresolved actor
markers; the subsequent test-only correction retains failed scopes for diagnosis.
Sol `7c12e0c3ba41e7bd7eee761ccc31dad7` and Opus
`1003e0a4ece01172b239a9c4bd5fcc8b` reviewed that actual correction and closed the
retention finding, with no actionable P0/P1/P2 in the delta. An independent native
review reached the same scoped conclusion. Root separately verified the final
27-test Mac and 363-test integrated receipts; reviewers did not execute them.

The Unix-socket fixture correction received actual-source reviews from Sol
`d5e3b801f48d3624c82ad9a5121eb8b3`, Opus
`4516025f05800e4bf7ef43cd7fa5289b` and an independent native reviewer. Both named
reviewers reported no actionable P0/P1/P2, inspected the new shared helper and
all six consumer files, and confirmed existing negative cases and cleanup joins
remain intact. They did not run the native Mac or Linux checks. Root validated
and read both full accepted review payloads.

Lower-severity limitations remain explicit: this standalone contributor helper
requires sole-waiter ownership; it does not defend against a competing process
waiter violating that precondition. Aggregated ordinary errors may print a
traceback rather than the single-error CLI message. The uniform grace cost is
accepted to preserve straightforward cleanup ordering. One failed fixture
finalizer may make a closure error the top-level exception while preserving its
primary assertion in Python's exception context; retained evidence is unaffected.
None of these verdicts establishes a new whole-system or external acceptance
result.

These are scoped source-review conclusions. Reviewers did not run the final
aggregate, inspect every descendant receipt or establish external acceptance.
Their verdicts do not imply zero defects. Root separately verified the actual
commands, process waits and retained evidence described here.

The diagram worker inspected 12 generated page/export captures across both
themes and two viewport sizes; Root additionally inspected two full-diagram
export captures. Both diagrams were reconciled against the production source
checkpoint `5e065e84`, including conditional absence-fencing semantics and the
Native prerequisite. Later acceptance-driver and caller-brief corrections do
not change the displayed state ownership or topology. The contributor renderer
cleanup repair also leaves the maintained diagram specifications and artifacts
unchanged, so regeneration would supply no changed system semantics. The binding
checks remain mandatory. Integrity checks passed;
visual inspection and source reconciliation are separate evidence.

## Local process fixture evidence

The latest local process run (Run 15) passed in 86.241 seconds on Go 1.27.4
with confirmed cleanup. It used actual Gateway and Delegate processes, two local
connectors and a controlled literal fixture. HTTPS/JWKS authentication, enrollment,
explicit device/project selection, accepted 36-byte result retrieval and digest
verification passed. Stable dispatch retries returned correlation metadata;
separate resolution established authoritative task observations.

The same retained FIFO observer, nonce, PID, task identity and execution count
survived an active-task Gateway stop with actual Wait and restart against the same
registry. Reconnection, resolution and duplicate dispatch did not create another
execution. Public cancellation established requested termination, an empty native
scope and actual worker Wait before the deadline while the fixture gate remained
held. Cancellation retry preserved its identity.

Explicit same-registry recovery completed: full-fleet routing coverage, inventory,
import, drain, reopen and finish. Early finish and regular enrollment were denied
during recovery. Four fixture attempts executed with a 30-second ceiling and at
most one active task; both roots had confirmed canonical cleanup. Earlier failed
runs remain failures with separate evidence and closure reports.

Run 15 used a frozen snapshot of maintained Native acceptance source, predating
the new borrowed-input port. It proves neither that port nor the physical-device
SSH controller. It also does not establish backup rollback, two physical devices,
separate underlying networks, installed-provider accounts or actual ChatGPT Cloud
acceptance. New nonloopback binding and remote staging/channel harness components
have focused regression evidence; physical execution remains a separate gate.

The Native core candidate used by these fixtures is committed at
`62b11d347dbd7d524f5f5322f3c9c85ecdb3a7a9`. A later independent CLI input-error
repair is committed at `ad2555987a49a1f5e5dcb58d9392c5aed251d322` in the same
dedicated worktree and PR. Its focused lifecycle/public-App regressions, lifecycle
race package and final documentation checks passed. Its full local app-package
race run failed the 30-minute aggregate watchdog at **1800.137 seconds**. The
last active test had run 45 seconds and its subtest eight seconds; the nonverbose
output does not identify all earlier serial costs or prove a deadlock in that
last test. Fatal timeout bypassed fixture cleanup, so descendant/resource closure
is unverified. No uncertain resource was removed or signaled, and the unchanged
suite was not retried. Separate exact-commit CI is recorded on the
[Native PR checks](https://github.com/hishamkaram/delegation-layer/pull/179/checks);
its result cannot erase the local failure or cleanup uncertainty. The complete
[Native CI run 43044064368](https://github.com/hishamkaram/delegation-layer/actions/runs/43044064368)
subsequently passed all 19 jobs on `ad255598`, including Linux/macOS gates and all
six distribution-install checks. Gateway CI now pins that reviewed revision.
The Native `scripts` tree is identical to `62b11d34`, so retained local Python
harness evidence uses the same source. The installed CLI was not replaced.
Independent Sol and Opus 5.5 reviews accepted the bounded
core corrections after source-backed challenges. The committed remote-harness
corrections also received scoped independent reviews; the normal physical-device execution path subsequently passed its
bounded fixture flow. No installed-provider or release verdict is implied.
The separate [Native prerequisite PR](https://github.com/hishamkaram/delegation-layer/pull/179) is open. Native CI passed and is recorded in
[PR run 42998412645](https://github.com/hishamkaram/delegation-layer/actions/runs/42998412645),
including Linux/macOS gates and all six distribution-install checks. The earlier
manual run omitted distribution jobs and is separate evidence.

## Milestones

Current implementation status follows the November 13 evidence above. Earlier
checkpoint failures retain their original scope; this table does not replace
the missing live acceptance or approve release.

| ID | Work | State |
| --- | --- | --- |
| M0 | Gateway engineering harness, contracts, architecture and instructions | Implemented; structural/workflow checks and source-backed review passed |
| M1 | Public Delegate boundary in its dedicated worktree, own harness and PR | [PR #179](https://github.com/hishamkaram/delegation-layer/pull/179) open as draft at `d24a2cc2`; all 19 exact-head checks passed. Earlier failures and cleanup uncertainty remain recorded separately. |
| M2 | Gateway registry, admin, OAuth, enrollment and grants | Implemented; real enrollment and public Auth0 SDK inventory/revocation verified. |
| M3 | WSS connector, local ceilings and Delegate adapter | Local/two-Mac fixture flows, persistent-service lifecycle and installed-Claude SDK execution on both devices passed. |
| M4 | MCP orchestration and recovery across real processes | Current controlled-provider matrices passed; current installed-Claude Gateway restart/same-identity duplicate and requested cancellation passed on Home. Actual Claude.ai Cloud returned verified PONG on Office. |
| M5 | Integrated hardening, docs and independent code reviews | Frozen proof gate passed in 418.979s with 421 Python tests/no skips and independent scoped Sol/Opus/native review. Exact `a8ad5f5` harness/Linux/macOS CI passed. Later Home operational corrections passed their own reviewed checks; reconciled prose uses affected docs checks. Review agreement is not live acceptance. |
| M6 | Live evidence matrix and release assessment | Current mandatory categories are supported within their recorded scopes; final scoped Sol/Opus/native assessments found no actionable P0/P1/P2. Historical P3 uncertainties are explicitly retained. Home/Office persistence, actual ChatGPT and physical IP migration passed; separate WANs remain operator-attested. Merge/release are separate. |

Root owns integration and Git. Native implementers own bounded packages and
tests. Independent Sol and Opus 5.5 high-effort reviews examine each current
candidate, actual diff, contracts and evidence. Correct every known P0/P1/P2,
rerun invalidated checks and review corrections before opening a PR.

Delegate changes use a separate branch/worktree and its existing AGENTS, skills,
configured tools and mandatory checks. The original checkout remains untouched.
Gateway uses adapted generic practices; it does not replace Delegate's harness.

Selected source-backed acceptance boundaries:

| Requirement | Evidence and limit |
| --- | --- |
| 0/1/200 authorized-device pagination | [MCP inventory test](../internal/mcpadapter/inventory_test.go) checks exact counts, page bounds, duplicates, another principal's empty inventory and an excessive limit through local HTTPS MCP and SQLite. [Registry pagination](../internal/registry/boundaries_test.go) rechecks a revoked grant. These are local integration fixtures, not 200 physical devices or a capacity claim. |
| Restore and stale preparation | [Registry recovery](../internal/registry/recovery_test.go), [root resumption](../internal/registry/resume_root_test.go) and [pending-root guards](../internal/registry/root_test.go) exercise credential reset, barriers, inventory completeness, original identity and refusal of stale creation. These are controlled local store tests. |
| Retry and delayed creation | [Gateway dispatch](../internal/gateway/dispatch_test.go) persists possible-send and reopens SQLite after a simulated lost acknowledgment; [registry confirmation](../internal/registry/store_test.go) checks concurrent confirmation/restart. Native's separate [connector tests](https://github.com/hishamkaram/delegation-layer/blob/d24a2cc2d568d1327c58e6520f6e48fb50d0606a/internal/taskdir/connector_test.go) exercise permanent refusal and generation barriers before fragments. The later real-provider retry remains intentional same-operation duplication, not actual wire acknowledgment loss. |
| Physical network/IP migration | The later operator-controlled Office switch changed observed TCP source IPv4 and produced a new authenticated WSS generation for the same credential, with preserved Gateway owner/config/audit prefixes. Original-network restoration is operator-attested and a fresh SDK call confirmed routability. Separate WANs are operator-attested; no per-flow public-WAN source claim. The earlier remote fixture alone did not prove this category. |
| Actual backup rollback | [Snapshot driver](../scripts/e2e_restore_rollback.py) restored an older consistent SQLite snapshot while later Native work remained live. Later correlation was independently present before/absent after rollback, then exactly reconstructed from a matching Native receipt; stale preparation conflicted and unmatched Native work stayed unattributed. Four controlled-provider attempts, two canonical root closures and creator cleanup passed. This is local real-process proof. |
| Stalled wire input | [Real-socket race test](../internal/httpsserver/slow_client_test.go) keeps the client open while TLS handshake, incomplete Upgrade headers or a guarded request body expire. Exact server connection closure and a healthy second request prove connection/request capacity release; owned Serve joins settle during cleanup. A source overlay disabling the header deadline fails at the intended assertion. This does not exercise a paid provider or an authenticated post-upgrade WSS frame. |

These anchors explain selected test coverage; they do not close the complete
acceptance checklist or broaden any dated live receipt.

## Engineering commands

- `make check`: configured quality, race, build, vulnerability, harness and docs
  gates. Missing tools or an empty runtime selection are not a passing result.
- `make e2e-local`: built Gateway + connector + actual compatible Delegate with
  an explicitly controlled fixture provider.
- `make e2e-provider`: opt-in real installed-provider execution with authorized
  credentials and a finite approved workload budget.
- `make e2e-external`: zero-task system-trusted HTTPS/SDK preflight for an
  expected issuer and two explicit device/project targets.

The local process harness passed its bounded fixture flow. The opt-in live
drivers and their recovery commands are documented in
[live acceptance](live-acceptance.md). Current installed-provider and Claude.ai
Cloud evidence is recorded above; these commands alone do not establish live
acceptance. The current acceptance/disposition is recorded above and in the
[release assessment](release-assessment.md); historical unknowns remain reported.
Delegate retains its own gates.

The complete configured Gateway gate passed on an earlier candidate on Go
1.27.4 in 1539.166 seconds. After subsequent Native-feature compatibility changes,
the then-current Go recipes `make fmt-check vet lint test-race build vuln` passed in
629.967 seconds with unchanged Go, module, compiler and tooling inputs. A preceding
invocation failed four test-function complexity checks; the tests were simplified
without weakening assertions and the invalidated checks were rerun.

An earlier CI-equivalent `make test-tooling lint-python check-docs verify-harness`
floor passed after the scheduling correction: all 260 tests executed with
no skips using the pinned Native acceptance source checkout, and pinned Ruff
passed. This includes the staging, correlated channel and controller corrections.
The formatter's ignored-dependency fix also passed all nine focused tooling tests
and an actual `make fmt-check` in 8.603 seconds. These are separate command results;
a failed aggregate invocation is not relabeled successful.

An earlier aggregate Go run failed an obsolete recovery transport fixture. Its
test-only correction now checks initial denial, complete fleet coverage, exact
prior-control drain and joined reconnect before recovery-only Status. Production
readiness was unchanged. The failed run is retained separately from the later
passing invocation. Diagram binding checks establish artifact integrity, not
semantic freshness or perceptual review.

Run the local harness only when its native acceptance slot is available:

```sh
make e2e-local E2E_ARGS='--delegate-repository /absolute/delegate/source --delegate /absolute/candidate/delegate --delegate-run /absolute/candidate/delegate-run --pueue /absolute/tools/pueue --pueued /absolute/tools/pueued --run-native'
```

The target builds Gateway and the test-only TLS/JWKS/MCP helper. The caller
selects an existing adjacent Delegate/runner pair and supervisor executables;
the harness runs them in place. It uses two local connector processes, private
configuration and the maintained literal Pi fixture, bounded to four sequential
attempts with at most one active task and a 30-second task budget. It uses no
provider account or paid request. Its private summary records failures and
unconfirmed cleanup; retain those resources until their owner proves closure.
This does not establish two physical devices, separate networks or cloud-client
compatibility. The helper requires the explicit `e2e` build tag and is excluded
from ordinary production builds.

The default work parent is the operator's home directory. `--work-parent`
selects another existing parent. Delegate state must lie outside the selected
provider's writable roots. The literal Pi fixture includes temporary directories
among those roots, so placing this fixture's state under `/tmp` fails admission.
Delegate performs the authoritative placement check.

The fixture records attempts before applying its execution and concurrency
limits. Acceptance checks those attempt and rejection counts again after joined
cleanup. Foreground daemon shutdown has one concurrent observer that performs
the maintained process owner's actual Wait, allowing strict PID-absence checks
to complete. Cleanup uncertainty remains a failed acceptance result.

The harness also exercises explicit same-registry recovery with retained
attributed and imported unattributed work, bounded to the same four fixture
attempts. Its evidence must state whether that recovery completed. Actual backup
rollback required a separate snapshot test; the later
[rollback driver](../scripts/e2e_restore_rollback.py) now supplies that local
actual-process category. Optional `--capture-native` adds
private native-control receipts for diagnosis. That variant adds a Python parent
and delays native stdout, which requires a separate evidence classification.

## Evidence categories

Current-host evidence includes actual SQLite stores, SDK MCP HTTP requests,
strict TLS device transport, revocation and resource-boundary tests. These are
component/integration checks, not actual ChatGPT Cloud acceptance.

A source-built Delegate candidate has also run two sequential controlled Pi
fixture tasks with private child configuration and no network or paid provider
request. Public CLI checks covered an unchanged task identity on retry, accepted
result bytes and descriptor, canonical execution closure, known-spec controls
and rejection of conflicting specs, cancellation, and two-project canonical
inventory/reopen. Both owned foreground engines have native Wait/cleanup receipts.
Cancellation's first reply remained asynchronous; termination was established
separately by canonical closure and native evidence before the task deadline.
This does not prove complete Gateway/connector process wiring or compatibility
of another installed Delegate executable.

An earlier deliberately retained long-path startup fixture has an unresolved
cleanup classification. It is separate from those two completed process runs;
no task/provider launch was observed for that failed startup. It remains an open
verification obligation, not a successful cleanup result.

Gateway process testing also exposed and corrected a real enrollment trust-pool
defect. HTTPS/WSS server trust and issued device-certificate trust now use
separate operator-pinned CA pools. Scoped certificate, renewal, reconnect and
re-enrollment tests passed, and the subsequent process run enrolled both local
connectors. Earlier failed runs have separate closure reports. A later real run
exposed an administrative observation timestamp sampled after its validation
timestamp. One post-reply timestamp now serves both roles; an advancing-clock
regression failed before the fix and passed afterward, and the next live run
passed private administrative resolution.

An earlier run returned `pending` twice during active execution. Investigation
found mandatory refusal fencing before cancellation. Delegate's live worker
holds the lifetime exclusion needed by that fence, whereas guarded native
cancellation can persist a stop request for the active owner. The connector now
resolves complete matching existing work before fencing, and its cancellation
path avoids that exclusion. The subsequent live run confirmed requested
termination as described above. The original failing run did not capture native
control stdout, so its exact native error and exit code remain unverified.

Adversarial review also found that a native cancellation stop receipt could be
combined with a different canonical task observation. Missing/wrong native task
and root IDs now reject the stop receipt; regressions demonstrated false
termination before the guards and rejection afterward. The root-ID guard is
included in the latest passing local process run. Fixture-gate reuse and the
same-registry recovery flow also passed. Native launch-identity corrections have since received scoped race and source
review evidence. The broader live matrix remains open.

Record local protocol, actual loopback processes, simulated network faults,
real-provider execution, two physical devices/networks, actual ChatGPT Cloud and
another MCP client separately. One category never proves another. For each
receipt record commits/dirty inputs, versions, platform, exact command, result,
scope, timestamps, cleanup and limitations. Use dummy secrets in privacy tests.

Fault/race scenarios cover delayed/duplicate requests, lost ACKs, partial writes,
refusal conflicts, root/project substitution, legacy writers, restart, revocation,
restore with late old preparation, result corruption, control-slot retention,
resource limits, malformed/oversized/slow inputs, canary logging and shutdown.

## Physical-device checkpoint

Two configured SSH targets completed bounded authenticated identity probes and
reported distinct Darwin boot sessions. That establishes two running OS sessions,
not underlying network separation or hardware attestation. Source-built Darwin
candidates were transferred to private fixture directories; no installed provider
account was used.

The first target enrolled, connected over outbound WSS and appeared online in the
normal controller run. Root initialization was rejected, so no fixture task
was dispatched and the second target never started. The retained aggregate error
does not identify whether inspection or the subsequent registry transaction
failed; zero recovery rows alone cannot distinguish a rejected transaction from
a path that never entered it. The first peer's final receipt confirmed all seven owned child Waits
and its SSH Wait. The aggregate run remains failed because its conservative
cleanup report also included the unstarted second target. No successful task or
aggregate cleanup is inferred from that narrower closure evidence.

A subsequent explicitly selected, zero-task diagnostic completed in 25.792 seconds
with controller/SSH/Native Wait and confirmed cleanup. Native startup inspection
and a fresh project refresh each returned valid public context responses under
the private capture launcher. Capture adds a Python parent and redirects Native
output to regular files before forwarding it. This is diagnostic evidence only;
it does not resolve the normal-path failure or prove physical task execution.
The original failure's child output and failure stage were not captured. A
subsequent direct zero-task diagnostic reproduced a fresh project-refresh
failure in 24.802 seconds with actual Wait and confirmed cleanup. This narrows
that later failure to the direct inspection exchange, but does not establish
the original initialization failure's branch or its root cause.

A separate metadata-only diagnostic identified the refresh rejection as HTTP
503 `device_offline`, before any routed Native call. Source investigation found
that transport published session presence as online before its handshake was
complete, while reservations correctly refused that session. Online and routing
readiness now derive from the existing handshake-completion signal and closing
state. The regression holds a real TLS handshake before capabilities finish,
then releases it and checks online routing separately from execution readiness.
The full transport race suite passed in 158.344 seconds. Sol, Opus 5.5 and an
independent concurrency reviewer accepted the correction after inspecting its
source and regression.

The next normal two-target run completed both root initializations and executed
four literal-fixture attempts, two per target, with no concurrency or quota
rejections. Two accepted results passed byte/descriptor checks. Two retained
fixture tasks overlapped and survived an actual Gateway stop/Wait/restart with
the same registry, identities, leases and attempt counts. These are partial live
proofs; the aggregate run failed in 205.089 seconds before normal cancellation,
because its conservative local scheduling guard had expired. Cleanup established
canonical root closure, seven owned control/service child Waits per peer and both
SSH Waits, all with zero exits. No full scenario pass is inferred.

The schedule now prepares both tasks before either dispatch, anchors each local
guard before its own dispatch, and prioritizes each first cancellation after that
root's restart checks. Both canonical requested closures precede cancellation
retries and gate release. Task budgets remain 30 seconds, local guards remain
25 seconds, and all lease/restart checks remain. Synthetic clock regressions
reject the old setup-inclusive guard and a wrongly moved global guard; exact
send/acknowledgment boundaries reject for each task. The per-task-only run still failed at the second acknowledgment, in
133.481 seconds, with confirmed cleanup. Three independent post-restart public
phases now use pairs of existing MCP helper processes under Native's process
owner; admissions and cancellations remain sequential. Every known helper is
joined on errors, and responses are matched by request index and original task
binding. No task budget or proof step was removed.

The resulting normal two-target run passed in **143.045 seconds**, with unchanged
runtime source inputs and confirmed cleanup. It used the source-built Go 1.27.4
Gateway and Native revision `62b11d347dbd7d524f5f5322f3c9c85ecdb3a7a9`.
All four literal-fixture executions completed the expected flow: accepted results,
overlapping held tasks, actual Gateway stop/Wait/restart, reconnect, stable
resolve/retry/resolve, requested cancellation with empty scope and actual worker
Wait before Native deadlines while gates remained held, cancellation replay,
authorization visibility, metadata/audit canaries, shutdown and cleanup.
Both peers reported exactly two attempts with no quota/concurrency rejection;
all fourteen owned remote control/service child Waits and both SSH Waits exited
zero. This is fixture-only physical-device acceptance, not installed-provider,
underlying-network or actual ChatGPT Cloud proof. Public revocation visibility
does not prove a certificate-specific reconnect denial; that remains explicit
in the run summary.

The next aggregate Go gate failed an older server fixture that assumed client
Dial return meant server handshake completion. Its repeated focused check also
exposed an assumption that socket join implied immediate session-map retirement.
The corrected test waits for Hub readiness, checks absent or offline/non-routing
revoked sessions, and retains actual revoked-certificate reconnect denial.
Independent review then identified that a duplicate session could mask a
credential-rejection test unless retirement was observed first. A bounded wait
for actual map retirement now precedes the revoked-certificate Dial.
Focused race count 10 passed in 27.278 seconds; the full server race suite passed
in 15.306 seconds. Independent review accepted the correction. The failed aggregate
run remains failed; its later build and vulnerability targets did not execute.
That failed aggregate is separate from the later successful configured checks
recorded above.

At that earlier checkpoint, physical certificate-bound reconnect denial was
unverified: generic audit events could not attribute a fresh credential denial.
The registration-only observation and subsequent physical proof below close that
specific gap. Network separation, installed-provider accounts and actual ChatGPT
Cloud remain unverified.

## PR and release policy

Open separate Delegate prerequisite and Gateway PRs only when their scoped
implementation/docs/checks and independent reviews pass with no known unresolved
P0/P1/P2. Record dependencies and tested revisions. Never merge an unreviewed
interface or substitute Gateway checks for Delegate's requirements.

Current authorization permits current-host tests first. External infrastructure
and paid provider workloads require named environments and approved budgets.
Unavailable mandatory acceptance stays blocked, not waived or replaced by mocks.
Native Linux/macOS behavior needs native evidence on each host.

Update Issue #1 with real milestone/check/review results. Distinguish implemented,
verified, blocked and release-ready. Do not merge, release or close the issue
automatically because a PR exists or CI is green.

## Fresh credential rejection after explicit revocation

A subsequent physical two-Mac fixture run passed in **114.132 seconds** with
unchanged tracked scenario inputs, four zero-cost fixture attempts and confirmed
cleanup. All fourteen remote control/service children and both SSH transports
had successful actual Wait receipts. It used newly built normal Linux/macOS
Gateway candidates and the tagged SDK helper, with Native source
`62b11d347dbd7d524f5f5322f3c9c85ecdb3a7a9`.

After all four operations closed, the controller read the current credential
identity through the protected admin API, persisted a private audit cursor and
explicitly revoked that device. It then observed a **new verified registration
rejected by Registry**, matching the frozen device/epoch/generation. The private
receipt identifies the exact audit segment, offset, record length and SHA-256.
Protected Recorder health was healthy before and after the observation.

This supplements the earlier public inventory/authorization revocation proof.
It does not identify unique certificate DER, establish an exclusive rejection
reason, prove client receipt of HTTP 403, or independently witness completion of
that audit event's fsync. The fixture owns the fresh private registry and sole
administrative writer; same-reference connector renewal remains allowed.
Installed-provider, multi-WAN and actual ChatGPT Cloud acceptance remain
unverified.

The run preceded two subsequently identified test-loader origin-check fixes.
Those fixes reject a foreign cached parent search path and foreign
`acceptance.py` providers before import. They do not change the tested Gateway
binaries or the fresh registration/Registry-denial behavior; their own regression
and source-selection validation must be assessed separately.

## November 21 remote filesystem candidate checkpoint

Two actual-process runs on one Linux host used source-built Gateway, the official
MCP SDK helper, Native and its adjacent runner. The source bases were Gateway
`8937a4a7adacd2121017e1313022ecf8406b8ed3` and Native
`8ca43c1366fe274950871cc0903a803d6203781c`, with uncommitted candidate changes;
these are not published release revisions. Reproduction inputs are described in
[local candidate verification](native-connect.md#verify-a-candidate-locally).

The corrected run passed with two local embedded connectors, real self-enrollment,
HTTPS authentication and mTLS/WSS. Each approved workspace exposed descendants
created after its approval. Directory pagination preserved hidden/non-UTF-8
names; ranged reads reconstructed exact fixture bytes; Git inspection returned
structural candidates; lexical and symlink escapes were denied. Linux's automatic
whole `/tmp` scope was exercised using requested test-owned children.
Four fresh public profile previews reported schema 3 and zero pins. Gateway
project/operation lists and canonical Native task observations stayed empty during
the filesystem stage, with zero fixture-provider attempts.

Each run then completed the three existing literal-provider fixture scenarios:
accepted results, same-operation retry, same-path directory replacement,
Gateway restart/reconnect and requested cancellation with canonical closure.
There were six fixture attempts across both runs, with no concurrency or attempt
rejection. All 111/116 respective owned control/service captures had completed
direct Wait receipts. Canonical task closure and temporary-fixture cleanup were
confirmed. Closed private evidence directories were retained.

The first run's pin count relied on dated WSS inventory; the corrected run added
the fresh public profile previews. Its first outer evidence exporter also rejected
a retained FIFO after runtime cleanup had completed; a later metadata-preserving
tar export retained that evidence without reading the FIFO. This was an evidence
handling failure, not a passing exporter run.

The diagnostic checker was subsequently strengthened to detect individual
17-byte canary ranges and their base64 forms. It was rerun against both immutable
capture sets, not presented as a third product run. All eight patterns were absent
from eight product log streams, two audit files and 48,017/48,018 metrics bytes per
run. Requested response captures were excluded from diagnostics checks. An
independent read-only review verified byte reconstruction, manifests, archive
contents and this limited sentinel scope; this is not proof against every possible
content leak.

**Unverified:** current integrated engineering gates, registry-loss intent binding,
new-route admission/continuation, installed providers, native macOS, browser/device
OAuth, separate physical networks, both Cloud clients and seven actual elapsed
days of Cloud login/refresh usability. These remain prerequisites to the paired
PRs and release verdict. No production configuration or Mac state changed for
this checkpoint.

## November 21 compact-dispatch process checkpoint

The scope-relative candidate scenario now passes using actual Gateway, MCP SDK,
two embedded Native connectors and the installed Pueue pair on Linux. Run the
[local candidate command](native-connect.md#verify-a-candidate-locally) with
`--compact-routes`. Both repositories remained uncommitted candidates on the
source bases recorded above; this is not published-release evidence.

The final run returned `native_connect_passed` in 99.323 seconds, with exactly
three literal-provider attempts and confirmed process and temporary-file cleanup.
It verified preparation and dispatch replay with stable IDs, exact accepted
results and closure, same-path replacement, Gateway restart/reconnect, and
historical status/cancellation after workspace approval removal. Public Native
inventory independently matched all three compact dispatch commitments.
Requested fixture canaries were absent from the checked product diagnostics,
audit and metrics.

Earlier runs exposed two real connector defects: guarded calls omitted the saved
workspace projection flag, and receipt validation incorrectly required a redundant
project-token header that Native omits for hash-addressed reads. Both were fixed;
canonical receipt identity checks remain required. The controller also corrected
an invalid textual timestamp comparison to compare the exact instant. The five
runs made 0, 0, 1, 1 and 3 fixture attempts respectively; every run confirmed cleanup.
The final successful run is separate from those failed/interrupted attempts.

The corrected connector package passed `go test -race -count=1` in 35.830 seconds;
its vet, lint and formatting checks passed. Driver regressions and Python lint
also passed. These focused results do not establish the complete engineering gate.

**Unverified:** successful continuation through an installed provider checkpoint,
native macOS and both original device states, physical networks, actual Cloud
clients and seven elapsed days of refresh/idle return. The literal provider does
not save a usable checkpoint. Later protected-message sizing corrections are
outside this process checkpoint. No production configuration or Mac state changed.

## November 21 reviewed candidate deployment

Gateway revision `958afe0c814875ce7e603bf30aaece9c5e233c5c` passed its complete
[harness and Linux/macOS engineering gates](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/44952678892).
Native revision `bac77dbf735f16997639311f0b1633120b923000` passed the
[Linux gate, auxiliary acceptance and all six distribution installations](https://github.com/hishamkaram/delegation-layer/actions/runs/44952678897).
That Native run's first macOS gate stopped on a public Go module archive TLS
handshake timeout, before runtime validation. Its dependent gate failed as well;
only those failed jobs were submitted for a retry after the run completed.
The retry subsequently reached runtime validation and failed
`TestSupervisorUpgradeColdPredecessorPublicCLINative`. Native CI remains failed.
The exact focused scenario passed separately on Linux and Home's native macOS;
those focused passes do not explain or override the aggregate failure. Bounded
failure diagnostics were added without changing the scenario's assertions.

Independent Sol and Opus reviews of the actual protected-control sizing and
atomic continuation changes, followed by the CI fixture corrections, found no
P0/P1/P2 within their inspected scope. Sol identified stale skill wording that
called the implemented continuation tool unfinished. The canonical reference
and plugin mirror were corrected to distinguish implementation from unverified
installed-provider acceptance. Review agreement does not establish live proof.

The authorized test Gateway was stopped through its systemd owner and confirmed
inactive with exit 0. A protected SQLite backup passed integrity checking before
the explicit schema-9-to-10 migration. Gateway identity, all 21 operations, 10
devices, four grants and two owner policies were preserved; every original
operation column compared equal to the backup. Six obsolete execution-policy
fields were removed through the supported migration.

The first deployment attempt changed the base service unit but missed an
existing systemd override that still selected the older binary. That binary
refused the migrated database, and the public endpoint returned 502. The base
unit was restored and the existing override updated to the source-built
candidate. The loaded service command was then verified, with zero restarts.
System-trusted public HTTPS checks returned OAuth metadata 200, Native discovery
200 and unauthenticated MCP 401. Metadata advertises `offline_access`; no Auth0
tenant setting was changed by this deployment. A separate official Go MCP SDK
client obtained an Auth0 test token and successfully called `list_devices`.
Its separate principal saw zero devices. This proves authenticated public MCP
transport, not device browsing or task execution. Its spent local token file
was removed after the client joined.

The existing compact-route process driver was also rerun against that Gateway
binary and Native's verified `bac77dbf` distribution, after the protected-message
sizing correction. It returned `native_connect_passed`: three literal-provider
attempts, no concurrency/attempt rejection, canonical closure for all three tasks,
and confirmed process and requested-temp-file cleanup. The two-connector flow
verified exact filesystem bytes, pagination, Git/escape checks, no browsing pins
or task creation, stable dispatch identities, same-path replacement, restart and
historical cancellation after approval removal. The checked eight log streams,
two audit files and metrics contained none of the eight fixture-canary patterns.
Private evidence was retained. This closes the earlier process checkpoint's
post-correction gap; it still does not test installed-provider continuation.

The verified Native candidate archive was extracted on both physical Macs.
Neither original installation was replaced. Both passive upgrade previews
recognized the original default profile, one workspace, zero pins and two
obsolete execution policies. Preview reports Native verification `not_run`;
it does not prove root-context equality, identity preservation or service
readiness. Home's existing profile still requires migration. Office has an
active task, which was left untouched. Actual upgrade completion requires the
logged-in macOS user's GUI service context.

The candidate's local Native filesystem CLI separately passed eight temp
list/read calls across the original Home and Office roots. Both canonical
per-user temporary directories and shared `/private/tmp` were discovered
automatically. Four binary reads each matched the expected 288 bytes exactly.
The original RootIDs and guards stayed unchanged, every invocation joined, and
all four identity-checked test files were removed. Approved-workspace discovery
returned `migration_required` with `run_gateway_upgrade_preview` on both Macs;
Git proof through those approvals remained blocked. No service, approval,
credential or task was changed. This is Native macOS boundary evidence, not
Gateway/MCP, Cloud or provider-execution acceptance.

**Unverified:** original-root Mac upgrades and execution, successful installed-
provider continuation, both Cloud clients' new-route acceptance, actual refresh
and seven elapsed days of login usability. No PR, merge or release readiness is
claimed by this checkpoint.

## November 22 SSH upgrade and Cloud browsing checkpoint

An actual same-user Background SSH session could target the existing macOS
`gui/501` domain: bootstrap of an owned one-shot probe succeeded, its child
reported Aqua, and supported bootout removed the exact test service. All owned
probe files were removed. No GUI session was created and no privileged helper,
tmux session or credential change was used.

Native's correction targets that explicit GUI domain for both registration
observation and controls. Exit-only probes discard launchctl output before
capture; missing jobs require a successful domain recheck before reporting
absence. Independent Sol and Opus source reviews found no P0/P1/P2 in this
correction. Native Home race tests for `internal/gatewayservice` and
`internal/gatewaycommand` passed on the reviewed source-built candidate.

Home's original-profile upgrade then succeeded through SSH, preserving the
root, device and generation-1 credential while moving profile version 2 to 3
and removing the two obsolete execution policies. The first automatic Native
handoff failed at `supervisor_transition`: the task-contained control child was
correctly refused. Direct public `supervisor ensure-owner` created and completed
one reactive operation, after which the original Gateway upgrade completed.
That workaround is evidence of successful recovery, not proof that automatic
handoff works. Its composition correction is recorded separately below. Gateway audit
metadata recorded authenticated WSS admission at `2026-11-22T05:41:28Z` with the
same credential reference. Global installed packages and Office's profile were
not replaced by this Home upgrade.

An authenticated public MCP catalog check negotiated `2025-11-25` and returned
all 19 tools, including `list_workspaces` and `list_directory`. The operator's
first Cloud session lacked these tools. After refreshing and enabling the
updated action list, actual ChatGPT Cloud reported successful workspace
discovery and a complete 53-folder listing of Home's approved Active-Projects
workspace, including eight hidden folders and both automatic temporary scopes.
No task was prepared or dispatched. The initial `limit: 200` call was rejected;
the advertised schema allows at most 100 entries per page, and the default-limit
call returned `eof: true`. Cloud result bodies are operator-reported; Root
independently checked the authenticated live server catalog.

The subsequent Cloud continuation probe dispatched its first task once, but
`collect_result` returned nonretryable `result_unavailable`. Public Native status
and one collection of that exact task corroborated rejected publication with
`provider_authentication_failed`; collection exited 4 and directed native
provider login. There were no accepted bytes, and no continuation was prepared
or dispatched. Terminal execution closure and released reservation do not turn
that rejection into provider success. No task retry or login was performed by
this diagnostic.

**Unverified:** Office's original-profile upgrade, automatic Native maintenance
composition, installed-provider continuation, current Claude Cloud acceptance,
refresh-token issuance and seven actual elapsed days of cloud login usability.
Native's aggregate macOS CI failure remains unresolved. These scoped successes
do not establish PR or release readiness.

## November 22 Native correction proof

The actual App Gateway-upgrade regression failed on the preimage at
`supervisor_transition` with `migration_required` while retaining the expected
Native operation. The corrected in-process App composition completed that same
operation against a real store, resident, daemon and source-built CLI. Profile
and OS-service edges were controlled doubles. The Linux regression passed in
51.46 seconds, including completed-A/current-B replay and contained/origin
completed-replay refusals; the existing cold-predecessor scenario passed in
25.04 seconds. Host/owner race coverage separately exercised exact-A/current-B
canonical replay without stale-owner contact, an actual Unix owner handler
blocked on bootstrap exclusion returning Busy then progressing after unlock,
and serving release while a real owned child Wait remained pending. Those are
separate cells, not a forced fully interleaved real-owner routing race.

A positive pipe-EOF regression independently failed before the reader fix:
`errors.Join(io.EOF, nil)` changed ordinary EOF into an error returned by
`io.ReadAll`, so valid stdin JSON was rejected. The correction preserves plain
EOF when descriptor control succeeds, retaining real read/control faults.
Focused race/cancellation checks passed without changing borrowed stdin flags,
deadlines or ownership.

Actual Home Darwin arm64, Go 1.27.4, then passed five focused `-race -count=1`
selectors: 17 top-level tests plus 16 subtests, zero skips/failures, 50.932 seconds
total. This covered EOF/cancellation, the real App and cold-predecessor scenarios,
maintenance guards, host completion fences and root-owner stop/Wait behavior.
The new source-built 0.9.0 CLI accepted finite `{}` from a pipe for
`filesystem scopes --request - --json` with exit 0. All 3,671 source inputs stayed
unchanged; test owners joined and test-only roots/temp were removed. Owned
source/candidate/evidence remain private intentional deliverables. Neither the
original registration nor a production service was changed by these tests.
An initial archive preflight rejected permission metadata before any tests;
all bytes matched, metadata was corrected in a second new directory, and the
failed preflight evidence was retained.

The independent native production-diff reviewer reported no actionable
P0/P1/P2/P3 within that inspected correction scope. Independent Sol and Opus
reviews then checked the exact 37 correction inputs and reported no actionable
P0/P1/P2 in that diff. Sol's separate P2 design finding concerns macOS provider
execution placement; it is not resolved by the service-control or maintenance
composition fixes. The corrected Native revision `d5208d35` has a separate
[CI run](https://github.com/hishamkaram/delegation-layer/actions/runs/44996630923).
Combined CI and original-service/provider acceptance remain separate gates.

A second operator-reported Cloud probe reused its existing operation rather
than redispatching it. Native's public status and one collection corroborated
another `provider_authentication_failed` rejection. No accepted bytes or
continuation were created. A finite owned one-shot Aqua job subsequently
reported Claude logged in, while a later SSH call of the same executable and
configuration directory reported no login. Neither call had the four inspected
Claude/API authentication environment overrides. The GUI job exited naturally,
was removed through its exact launchd label, and its identity-checked files
were removed. These dated observations support an execution-context hypothesis;
they do not identify the failed task's historical context or prove its Keychain
cause. Original-state recovery and provider continuation remain unverified.

## November 22 original Home handoff and Native provider proof

The corrected Native revision `d5208d35` passed all 22 jobs in
[CI](https://github.com/hishamkaram/delegation-layer/actions/runs/44996630923),
including the full macOS gate. Gateway `57ac598` passed all three jobs in its
[matching CI run](https://github.com/hishamkaram/delegation-layer-gateway/actions/runs/44998593189).
These successes do not explain the earlier aggregate macOS failure.

One actual Aqua control job ran the supported Gateway upgrade against Home's
original root and a different reviewed candidate installation. It returned
pending with an exact reactive Native operation. One subsequent public
`supervisor ensure-owner --complete-upgrade` completed that same operation;
one same-profile Gateway finalization then verified Native context/capabilities,
preserved device identity, completed the source CAS and registered the service.
Authenticated WSS admission followed with the same generation-1 credential.
All three control jobs exited naturally; exact labels were removed, direct
children joined and identity-checked control files removed.

The GUI upgrade wrote its minimal ambient PATH into the service definition.
A subsequent natural-GUI provider test stopped at `prepare-provider` with
`provider_unavailable` and explicit-ID task creation `unknown`. That identity
was retired without observation or replay; its private inputs remain retained.
Source inspection placed this invocation's refusal before ordinary task creation
and submission, but did not prove the identity's present absence.

Passive checks confirmed that both the natural GUI and actual service PATH
omitted all six installed provider executable names. Supported service
uninstall/install/start restored the same user's existing SSH PATH, preserving
the profile, executable and service label. The validated definition contains
only PATH in its environment; all six executable names resolved in place.
No installed executable was copied, hashed or invoked by those lookup checks.
The exact device reconnected with its existing credential after this repair.
This is an operational configuration repair; upgrade PATH preservation is not
yet implemented in production source.

A new, independent Native test used Native-allocated task identities and actual
Aqua context, overriding only PATH with the validated service configuration.
The first Claude turn committed exactly eight bytes, `FIRST_OK`, with SHA-256
`5f11dd5eea3687a1d9eeb64f0975bfcb83f24c444d3832f9e1565a05664a0a07`.
The conditional continuation committed the exact 28-byte remembered marker,
with SHA-256
`44636498b62cc09580fb4fe865aae22484bba658d2dd039db8a214a88e114420`.
Both complete payloads were saved through the public descriptor API and
independently length/hash/byte verified. Parent/predecessor links matched;
Native reported continuation mode `native` and session source `observed`.
No model override was requested; the provider reported `claude-opus-5-5`.

The initial continuation admission returned the documented `not_created`
supervisor-migration prerequisite. One same-root migration reported
`migrated`/`retry_dispatch`, followed by the argv-identical continuation retry.
Thus three admission calls produced two confirmed-created provider turns.
All new GUI/control resources joined and were removed. Shared-root task history
and the earlier uncertain identity remain retained. Ordinary Native controls
did not export a raw provider conversation ID or connector execution-closure
witness. This proves installed-provider Native continuation, separately from
MCP routing or a Cloud client.

The operator reported saving the required Auth0 offline-access, refresh grant
and lifetime settings. Fresh Cloud issuance/refresh and seven actual elapsed
days remain unverified. Office's original root was only inspected/staged;
its running scheduled work was left untouched. No PR, merge or release
readiness follows from these checkpoints.

### Actual Home Cloud two-turn acceptance

After saving the Auth0 settings, the operator reported a successful actual
ChatGPT Cloud Gateway test on the same Home device and approved project. Fresh
capabilities showed online, Delegate-ready, open admission, Native continuation
and task read/cancel access. The exact 90-second Native budget was accepted;
this does not test timeout enforcement or enumerate supported durations.

One prepare/dispatch returned `FIRST_OK`; one conditional continuation
prepare/dispatch returned the exact 24-byte remembered marker. The client
reported retrieving the actual accepted chunks and independently decoding and
hashing them with Python. Root separately verified the bytes supplied in that
report against both lengths and digests. Root did not retrieve the Cloud tool
responses independently. The first digest matched the eight-byte Native
checkpoint above; the second was
`4b6b7f5cacd8e43b9b69e62ab18d54358856ecc80867a7e8c5d3cb57f300ea86`.
Both reported final delivery `resolved`, observation `terminal`, closure kind
`registered-native` and reservation false. The predecessor link was supplied
to the successful continuation request; status did not separately echo it.

The client reported one retryable status `resource_limit` and one retryable
collection `pending`; only passive collection was retried. Exactly two
dispatch calls were reported. No replacement, redispatch, admission recovery,
credential change or device switch occurred. Earlier rejected operations were
left untouched. Root subsequently read only these two operations' Gateway
registry metadata. Both task identities, result lengths/digests, terminal
closure observations and released reservations matched the report. The
successor's stored predecessor operation and task also matched. This verifies
Gateway correlation and cached Native observations independently of the
client report; it is not an independent retrieval of accepted bytes.
This proves the reported Home Cloud/provider/continuation
scenario, not actual refresh-token exchange, seven elapsed login days, another
Cloud client, Office execution or automated GUI maintenance.

### Home installation handoff and temporary recovery

On 22 November, the public `gateway upgrade` command activated Home's owned
`d18b9e44` source-built candidate on its original default state. One initial
invocation returned typed pending; one explicitly permitted reconciliation
completed the same Native operation. Both automatic GUI jobs reported their
owned children joined and their jobs cleaned. The original root identity,
registration, credential generation and validated service PATH were preserved.
Gateway recorded an authenticated reconnection using the same credential.
Office's original service and scheduler remained untouched.

This handoff exposed a separate readiness defect. Passive status still reported
`legacy_present` with `run_supervisor_migrate`. A read-only Native projection
confirmed that the private generation was complete and current, but the
inspection head still selected its predecessor (`GroupCleanupDue=true`). There
was no pending private upgrade or prepared inspection successor. A scratch
two-installation regression independently reproduced completed Gateway upgrade
followed by refused continuation and serial inspection, without a setup or
cleanup failure.

For temporary restoration, the operator ran one supported `supervisor migrate`
from a normal Home macOS Terminal using the staged candidate. It returned
`migrated` and `retry_dispatch`. Subsequent passive status reported a current
installation binding, clear migration readiness and `next_action: none`. A
second read-only projection confirmed head, active and published binding agreed
and `GroupCleanupDue=false`. This recovery did not dispatch provider work. It
does not prove unchanged daemon lifetime or history bytes across the operator
command; no matching before/after baseline was captured for those claims.

The separate recovery is a temporary operational mitigation. The fixed-build
original-root proof of the automatic Native-owned correction remains pending.
Home's submission pause was released; local commands must use the staged
candidate until the compatible release. No PR or release readiness follows
from the preservation or temporary-recovery evidence.

### Automatic inspection-readiness correction: Linux proof

The Native correction separates historical upgrade completion from current
admission readiness. Replaying a completed operation remains read-only. A
separate internal request for that exact operation uses Native's existing
startup and inspection-routing owners; Gateway verifies the original root's
readiness before changing the profile or restarting its service.

The source-built Linux regression `TestGatewayUpgradeCompletesExistingInspectionGroup`
passed under `-race`, including continuation validation and serial inspection
after a two-installation handoff. The retained-operation recovery regression
`TestGatewayUpgradeReadiesCompletedCurrentGenerationAfterDaemonStop` also passed
under `-race` (40.46 seconds). It used the actual App, Native owner, store,
resident and Pueue. Its historical retained intent was fixture data; the GUI
Manager still performed its real claim, finish, join and cleanup. Recovery
changed the stopped daemon's runtime birth, preserved the completed operation
and history, and settled a subsequent same-target identity-publication receipt
without another runtime birth. This does not establish how an earlier GUI
receipt arose or prove macOS launchd placement.

The exact custodian-contact regression
`TestUpgradeReadyCurrentContactsCustodianWithoutRetirement` passed separately
under `-race`. It was omitted from an earlier 124-pass selector, so that earlier
aggregate is not evidence for this case. The genuine-uninitialized App upgrade
also passed its four partitions, preserving startup on first dispatch and
rejecting malformed, wrong-type and symlinked private state.

These are local composition and fault-test results. Final-head CI,
fixed-build original-root macOS acceptance and OAuth refresh/week-long login
acceptance remain separate gates.

The additional pending-without-operation retry regression failed with the old
Manager and passed with the correction. Its focused race selection ran 53
checks with no skips. Those cases use real Manager/profile storage and a Native
boundary double; the actual Native/Pueue composition above is separate evidence.
Native commit `f3587686` contains the integrated correction. Its full CI run
[45052860577](https://github.com/hishamkaram/delegation-layer/actions/runs/45052860577)
has started; no successful final-head verdict is claimed here.

### Final correction: actual Home macOS scratch proof

The immutable `f3587686` source built with Go 1.27.4 on Home. Its source archive
was matched to the Git archive, and all 3,695 source entries and 287 directories
were unchanged after build and testing. The first race-test invocation failed
during C compilation before any test or Native fixture started: the compiler
could not find system headers. Read-only diagnosis found the installed SDK and
headers. A command-local `SDKROOT` and absolute compiler selection passed a
syntax-only header probe, then the same exact
`TestGatewayUpgradeCompletesExistingInspectionGroup` passed under
`-race -count=1` (one test, zero failures/skips; 29.988 seconds overall).
No global developer-tool setting or installation changed. The original failed
invocation remains recorded; its inherited SDK selection was not captured.

This was an actual Darwin Native/App/Pueue composition with SDK, service and GUI
edges doubled. All owned commands joined, and the successful fixture completed
its runtime cleanup. It made no original-root, Office or provider change.
The subsequent `4d72ee3e` correction changes only two Markdown mirrors to meet
the existing skill-packaging bound; it does not retarget or relabel this
candidate's `f3587686` provenance. Fixed-build original-root handoff and provider
acceptance remain outstanding.

The later `ec866dfa` delta changes only three assertions in the GUI-upgrade
tests. Initial verification failure still requires zero maintenance calls; its
next explicit fresh upgrade now correctly requires one. A post-CAS failure
checks one call before retry and the same total afterward, proving the NoNew
retry adds none. The actual macOS CI failure exposed the old expectations;
production code was unchanged. Full affected-package race testing passed 409
checks with five Pueue-dependent skips. A separate configured native run passed
all five missing partitions and their parent, with Wait joins and cleanup.
Sol and Opus independently reviewed the delta without P0–P3 findings. The
original failed CI remains a failure, and final-head CI is still required.
