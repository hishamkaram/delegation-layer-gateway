# Delegation Layer Gateway

**Your AI app. Your installed agents. Your machines.**

Delegation Layer Gateway is a self-hosted Model Context Protocol (MCP) server
that connects configured, authorized AI clients to agent CLIs on your own devices.
Ask for a plan, a second review or a coding task from your existing AI interface;
the selected agent runs the task and the result returns to that client.

[Delegation Layer](https://github.com/hishamkaram/delegation-layer) runs and
supervises the task on Mac or Linux. Gateway handles authenticated access,
device selection and routing. One device or several can be connected; the AI
client and agent do not have to run on different machines. You manage the agent
installations, accounts and settings.

**[Get connected](#get-connected)**
· [Delegate overview and demo](https://github.com/hishamkaram/delegation-layer)
· [Trust model](#ownership-and-trust)

## From your AI app to a result

1. **Choose where to work.** Your MCP client lists authorized devices, selects
   one device, directory and installed provider, and supplies an explicit
   execution budget.
2. **Run under supervision.** Gateway routes the request to Delegate, which owns
   admission, execution, progress, cancellation and result evidence.
3. **Bring the result back.** Collect the result in the originating client and
   confirm execution closure separately. If a response is lost, attempt recovery
   using the recorded operation identity; do not start a new task while the
   original outcome is uncertain.

For example, from a configured Claude client:

> On my connected device, ask Codex to review my launch plan read-only,
> with a 90-second budget. Return the biggest risk and a safer three-step plan.
> Collect the result and confirm execution closure.

Claude and Codex are examples, not required choices. Client compatibility and
installed-provider readiness depend on your setup. Accepted execution evidence
does not certify that an AI recommendation is correct.

For reusable planning/review specialists and recurring work, see Delegate's
[Teams](https://github.com/hishamkaram/delegation-layer/blob/main/docs/teams.md)
and [schedules](https://github.com/hishamkaram/delegation-layer/blob/main/docs/getting-started.md#recurring-tasks).
These are Native capabilities; Gateway does not add a workflow engine or expose
every Native management command as an MCP tool.

## Get connected

Check [compatibility and evidence](#compatibility-and-evidence) for the versions
and acceptance scope that apply to your installation.

1. Host a trusted Gateway using the [deployment guide](docs/deployment.md).
2. Install compatible Delegate and authenticate your chosen agent CLI on each
   executing device. Follow [device connection](docs/native-connect.md).
3. Connect your MCP client to your Gateway's public `/mcp` endpoint and complete
   OAuth login; see [client authorization](docs/deployment.md#gateway-configuration).
   Then try one bounded task and collect its result.

For cloud-client refresh settings, see [refresh access](docs/cloud-login.md).

Clients connect over HTTPS; device connectors initiate outbound WSS connections.
Gateway and Native setup are required, even when using one machine.

## Compatibility and evidence

**Gateway 0.4.1 pairs with Delegate 0.11.0.** Each new dispatch and continuation
must explicitly choose a positive execution duration or `unlimited`; there is no
automatic time budget. Delegate retains supervision and cancellation. Unlimited
requests require matching Native capability support.

The 0.4 series adds unrestricted filesystem/cwd access for new
profiles, optional workspace restriction, Native-owned unrestricted execution
defaults, local-task reads and current lifecycle observations. Existing profiles
keep their prior restriction until explicitly changed. Unsupported provider
permissions fail before launch. It requires the coordinated Native
and Gateway changes; historical acceptance below does not validate it.

Connect with `delegate gateway connect`; unrestricted mode needs no workspace
approval. Use `delegate gateway access show` to inspect the
committed policy. Project aliases remain a legacy route.
The [release assessment](docs/release-assessment.md)
records source verification, Codex/read/error acceptance and deployed-runtime limits.
Start with the [Native connection guide](docs/native-connect.md) and
[cloud refresh setup](docs/cloud-login.md). Installed releases and the historical
MVP evidence below have their own recorded scope.

**MVP implementation and live acceptance passed within the recorded scopes.** Real process flows, installed-Claude
execution and persistent connectors passed on both Macs. Auth0-backed SDK,
ChatGPT Cloud and Claude.ai tasks passed; rollback, network reconnection,
cancellation and resource-expiry checks have separately recorded evidence.
Independent final assessments found no actionable P0/P1/P2 in their inspected
scope. Historical P3 uncertainties remain reported with their paths retained;
merge and release publication are separate. See the
[release assessment](docs/release-assessment.md) and
[evidence and remaining gates](docs/verification.md).

## Ownership and trust

Gateway owns device enrollment identity, authorization, connectivity, routing and
metadata observability. The identity provider authenticates users. Delegate alone
owns task admission, execution, supervision,
cancellation and accepted outcomes. Gateway does not run a second task engine.

The Gateway is trusted to see request and result plaintext. TLS protects both
network hops; this MVP does not provide confidentiality against its operator.
Users sharing a device account are trusted peers: selecting a project controls
routing, not operating-system isolation.

## Development

Read [contributing](docs/contributing.md), [architecture](docs/architecture.md),
[public contracts](docs/contracts.md) and [harness provenance](docs/harness.md).
Repository instructions live in [AGENTS.md](AGENTS.md).

The exact compiler is pinned by `.go-version`; `go.mod` states the language
minimum. Select that installed compiler explicitly and keep `GOTOOLCHAIN=local`.
Use `make verify-harness` for the harness and `make check` for the applicable
engineering gate. Runtime and live acceptance are separate; see
[verification](docs/verification.md).

Track delivery and evidence in [Issue #1](https://github.com/hishamkaram/delegation-layer-gateway/issues/1).

For this host's isolated reverse proxy setup, see [Nginx setup](docs/nginx-setup.md).
The helper does not start Gateway or establish live MCP acceptance.
Runtime configuration and enrollment are described in
[candidate deployment](docs/deployment.md).
Opt-in provider execution and zero-task HTTPS/SDK preflight are described in
[live acceptance](docs/live-acceptance.md).
