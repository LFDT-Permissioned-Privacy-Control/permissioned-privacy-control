# V2 operational server

`cmd/ops-v2-serve` composes the native Go permission engine, identity broker,
wallet linking, Guard v1 admission, recorded RPC/Explorer reads and protected
disclosures. This executable links the operational SQL adapters. It does not
import the legacy server or make SQL the source of configuration authority.
The separate `cmd/ops-v2` remains the configuration authoring and validation CLI.

Build this delivery explicitly with `make build-v2` (installed frontend
dependencies required), or use `docker build -f Dockerfile.v2 -t ops-v2 .`.
The native image contains the server, offline commands and central browser
assets at `/app/web`; set `webDirectory` to that path and mount the approved
files, TLS keys and durable activity directory. Its entrypoint is
`ops-v2-serve`; override the entrypoint to run an offline command with the
appropriate separate credentials. The existing `build`, `build-prod` and
`Dockerfile.backend` targets select the legacy server.

Native builds use `production,prover_disabled` and disable CGO. The latter
disables the unused C proof generator, not the real Go Groth16 verifier. The
native runtime image contains neither `solc` nor the optional EVM backend.

The central browser adapts the original Admin layout, organization/group and
contract inspection, and account presentation. Its [configuration
viewer](v2-configuration-viewer.md) reads public source folders provisioned on
the server. **RBAC → Configurations** selects the folder represented throughout
the dashboard; external changes refresh it automatically. Opening a folder
changes neither the runtime policy nor the person's actual roles. There is no
configuration editor, local import/export, comparison, approval, publication
or running-version comparison. Account changes, expiry and unavailable source
reads clear protected source data and open inspections.

Separate native pages provide selected compliance settings, travel records,
disclosure cases and authorized data/audit reads, organization-admin Access Logs
and read-only diagnostics. Access Logs uses the shared durable activity recorder
before protected output; external disclosure remains case-authorized.
Configuration changes still require the approved Git
and deployment process. These pages do not introduce a mutable policy API or
an unrestricted user/log directory. The account page supports operational
wallet linking and an explicit short-lived own-token download for the optional
local wallet helper. See the [local walkthrough](v2-local-demo.md).

## Configuration and startup

The deployment selects immutable approved files, then starts the server with
the exact digest of its runtime JSON:

```sh
ops-v2-serve --config /etc/ops/server.json --sha256 sha256:EXPECTED_HEX
```

The runtime file has `apiVersion: "ops.server/v2"` and
`kind: "OperationalServer"`. Unknown, duplicate, null and incorrectly cased
fields are rejected. The complete field definitions are in
[`config.go`](../../internal/operational/v2server/config.go),
[`data_config.go`](../../internal/operational/v2server/data_config.go) and
[`protected.go`](../../internal/operational/v2server/protected.go).

The main sections are:

| Section | What the deployment supplies |
| --- | --- |
| `listen`, TLS files, `webDirectory` | TLS listener and the built central browser assets. |
| `core` | Approved creation-observed runtime bundle, its manifest digest, environment and chain ID; loaded with the delivery profile. |
| `brokerSelection` | Separately approved multi-provider broker bundle with matching identity catalog, environment and chain ID. |
| `broker`, `wallet`, `sso` | Deployment namespaces, expected recovery epochs/generations, secret environment references and pinned SSO source files. |
| `data` | Fixed node endpoints and credentials, Guard mode bindings, restricted operational readers/writers, activity spool/source, index binding, cursor/pseudonym keys and pinned read policies. |
| `protected` | Case-store epoch, historical namespace model era, fixed data-organization node sources and separate administration/render/data-cursor key rings. |
| `explorerOrganizationId` | Optional validated deployment organization. If omitted, an Explorer request must have exactly one verified mapped organization; ambiguity is denied. |
| `configurationViewer` | Optional absolute public-source directory, explicit `single`/`folders` layout and trusted whole-project audience. Folder reading stays outside Core and does not activate files. |
| `ingress` | Optional `trustedProxies`: 1–64 distinct IP addresses or canonical CIDR prefixes. Request admission (the server and broker request budgets and per-client broker concurrency) keys on the right-most `X-Forwarded-For` address that is not a trusted proxy when the TCP peer is trusted, otherwise on the TCP peer. Entries may carry a port. An IPv6 client is keyed by its /64. When a budget's key table is full, new keys share one overflow budget of the same size until older keys expire. Activity records keep the TCP peer. |

DSNs and private keys are supplied through the named environment variables,
not literal JSON fields or request parameters. Binary keys use canonical
unpadded base64url with the exact length required by the consuming component.
Node credential headers and approved provider/price-feed secret references
must match their selected sources.

Startup validates both bundles, pinned policy files, keys, TLS, store bindings
and concrete adapters before opening the listener. Core has no runtime policy
watcher, SQL settings fallback, mutable policy API, user directory or membership table.
The optional Admin viewer observes its separate source directory; unreadable
viewer contents do not make RPC/Core unready. Invalid trusted viewer settings
are rejected with the rest of the startup configuration.
Each request derives its groups from verified claims and the selected Git rules.
Membership evidence is bounded to five minutes; renewal cannot reset the age
of stale provider evidence.

`GET /health/live` reports process liveness. `GET /health/ready` returns 204
only when the configured operational dependencies pass their checks; otherwise
it returns 503 without dependency details. It checks live SQL roles, schemas,
recovery bindings and reported observer readiness, the audit recorder, node
network identity/sync status, Guard producer readiness and any mandatory price
observations. Monitoring should use this endpoint before returning an instance
to traffic. Indexer availability is checked by Explorer and disclosure reads,
not by this global gate: an Indexer outage does not block ordinary OPS RPC or
startup. All configured data-plane node credentials are checked against chain ID and genesis.
Sync status is additionally checked on the default/protected nodes and on
credential bindings used by history, mined traces, submission or explicit sync
queries. A call/state-only key does not need a new sync permission for health.

One probe runs at a time, with at most four checked dependencies in parallel
and a three-second probe deadline. A completed sample is reused for at most one
second; shutdown or a local recorder fault invalidates success immediately.
This is a sampled dependency check, not an atomic fleet-wide guarantee or an
external identity-provider availability check. Requests still validate their
exact node anchor, observer progress, permissions and data freshness.

An actual node HTTP 429 starts a one-second local cooldown for that exact
configured node URL and credential header/value. Aliases using the same
credential material share it; different credentials or URLs remain independent.
Configured unauthenticated nodes use an endpoint-only cooldown. All native node
clients, including protected reads and readiness probes, share these fixed
startup bindings. A cooldown can therefore temporarily fail readiness; the
ordinary health sample may retain that failed result for up to another second.
Cooldown calls fail immediately without reaching the node. OPS does not sleep,
retry, replay a transaction, reset the caller's deadline or relay the node's
error body. Existing typed unavailable and uncertain-submission results remain;
this does not make upstream 429 a new client HTTP 429 contract. A failure at the
broadcast handoff remains an uncertain submission, including a locally
suppressed call; OPS does not claim the transaction was never submitted.
A late successful
call does not clear a newer cooldown. This is per-instance node-load protection,
not a shared rate quota or a guarantee against network denial of service.

The server allows up to four concurrent signed transaction preflights and
four concurrent debug traces per verified principal on each OPS instance.
Each operation releases its slot when its request finishes. Login and SSO
share eight concurrent requests, with up to four per admission client, and a
budget of 600 requests per minute per client. The admission client is the TCP
peer, or behind a proxy listed in `ingress.trustedProxies` the client it names
in `X-Forwarded-For` (see the `ingress` row above).

Every request passes through the Explorer token gate before routing. A request
whose bearer names the Explorer read audience reaches only the Explorer's read
routes and read-only RPC methods; every other route, including routes added
later, answers 403 `explorer_token_not_permitted`. Requests with Core tokens are
unchanged. The route list is in
[Explorer read token](v2-enterprise-sso-runtime.md#explorer-read-token).

## Operational storage and workers

Initialize stores using their offline administration commands and distinct
owner credentials. Serving credentials must have only the component's checked
application/reader rights; the server performs no DDL, grants or bootstrap.
Existing stores must be recovered using their component's recovery procedure,
not initialized as empty to bypass lost revocations or admission facts.

| Component | Durable operational state | Setup and reference |
| --- | --- | --- |
| Broker | One-use login/proof transactions and refresh families. | `ops-v2-identity-migrate`; [identity broker](v2-identity-broker.md). |
| Wallet | Proof-backed links, challenges and permanent revocations. | `ops-v2-wallet-migrate`; [wallet](v2-wallet.md). |
| Admission/creation | Used approvals, declarations, decisions and creation observations. | `ops-v2-admission-migrate` and creation-observer tooling; [admission](v2-admission.md), [current wallet source](v2-current-wallet-source.md). |
| Historical namespace | Qualified historical ownership/cohort facts and permanent denies. | `ops-v2-namespace`; [history](v2-history-reads.md). |
| Activity | Sealed request completions and their local durable spool. | Apply the repository's exact lean audit migrations 001–004 offline first, then `ops-activity-admin migrate` applies 005+006; [recording](v2-rpc-activity.md). |
| Disclosures | Operational cases, revocations and exposure audit records. | `ops-v2-disclosure-migrate`; [protected data](v2-protected-data.md). |
| SSO | Bounded one-use application handoffs. | `ops-v2-sso-migrate`; [SSO storage](v2-enterprise-sso-storage.md), [runtime](v2-enterprise-sso-runtime.md). |
| Explorer index | Retained indexed candidates, never policy authority. | A separately managed indexer, accessed only through its bounded gRPC read service. Its database credentials stay inside the indexer. |

The activity006 organization/order index requires draining every OPS reader/writer
sharing that database before the owner migration. The explicit owner-only
`downgrade-to-005 --drained` operation supports an old-image rollback without
rewriting history or changing grants; see [activity source](v2-activity-source.md).

The server seals activity, checks its health and verifies the retained activity
hash chain at start and every 15 minutes using its existing read-only
credentials. Chain violations are written to the service log and, when
`data.activity.tamperWebhookURLEnv` names an environment variable holding an
HTTPS URL, POSTed to that webhook; an invalid URL refuses startup. A pass that
cannot read the database is logged but not reported as tampering. The deployment separately
runs the required indexer, creation observer and selected retention workers.
Keep owner/retention credentials out of the serving environment and preserve
the original spool across restarts; do not start a second spool owner.
The native image does not contain the baseline audit migration files or a SQL
client. Apply that prerequisite from the repository with separate offline
tooling; `ops-activity-admin` is not a replacement for migrations 001–004.

OPS's `data.index` selection contains `grpcURL`, `cursorKeyEnv` and
`pseudonymKeyEnv`. The consumer uses the typed `chain_indexer.v2` service,
bound to the configured chain and genesis. There is no Indexer DSN, SQL
fallback or operator-supplied dataset epoch. The Indexer supplies its durable
dataset epoch and contiguous coverage floor; sealed OPS cursors bind these
facts to the query, actor, selected policies and wallet state.

The Indexer owns its schema, SQL and short read transactions. RPCs are
stateless; every continuation carries a typed position and the original
anchor, epoch and floor. OPS retains the original operation deadline and
cumulative rows/bytes/call budgets across RPCs and delivery checks. No read
handle or database transaction persists between calls. Epoch, anchor or floor
conflicts fail explicitly; pruned history returns `history_pruned` instead of
an empty list. OPS performs permission checks, live-node qualification,
privacy rendering and final audit/output checks. Authorized historical point
lookups may use the existing node fallback; range reads do not invent missing
history.

A first protected history read selects the Indexer's committed anchor at or
below the observed node head, then independently qualifies that exact header
against the configured live node. Ordinary ingestion lag therefore narrows
the read's labelled retained cut. Continuations retain their original anchor,
epoch and floor; they never move forward to a newer head.
Protected transaction lists return at most two rows per page, or one when an
address-specific read also needs a separate eligibility witness. Follow the
opaque continuation to retrieve the rest. The requested limit is an upper bound;
the original query and cursor binding remain unchanged. This keeps whole-block
qualification and final checks inside the existing physical-call budget.
Scopes whose mandatory ownership evidence exceeds that budget still fail
explicitly; an empty or final page is never used to hide exhausted work.

The unauthenticated Indexer listener must be reachable only from OPS. Its
database must be reachable only from the Indexer. The Explorer backend must
reach neither that listener/database nor raw node RPC. The deployment in
`deploy/v2-private` and `scripts/check-v2-indexer-network.mjs` provide the
private-network configuration and actual namespace connectivity checks.

Schedule the `cleanup` subcommands of `ops-v2-wallet-migrate`,
`ops-v2-admission-migrate` and `ops-v2-disclosure-migrate` with their separate
retention DSN environment references. Each invocation performs one bounded
batch and exits; the interval settings do not start a scheduler. They reuse
`RETENTION_WALLET_CHALLENGES_*`, `RETENTION_COMPLIANCE_*` /
`RETENTION_TRAVEL_RECORDS`, and `RETENTION_DISCLOSURE_*` respectively. Admission
cleanup also requires the exact network/generation/coverage binding. Wallet
cleanup never removes links or revocation history, and admission cleanup keeps
used approvals and their evidence. Use the separate broker/SSO cleanup and
activity pruning commands for those stores.

`/rpc`, `/rpc/{org_id}` and the root RPC path share one activity Recorder with
`/api/v2/explorer/`. A protected disclosure uses its separate durable case audit
before exposure. A known successful commit is required where a component
returns a commit receipt. An uncertain commit can have durable effects without
a successful response; preserve the original idempotency key and inspect the
component's durable state rather than inventing a new operation.

## Privacy and feature limits

Disclosure authorization comes from standing Git-approved rules. A permitted
case is checked and audited automatically; there is no customer approval step.
The Explorer adapts its protected views to the existing case/read API rather
than introducing a second grant authority.
Event disclosure reads use that same case/read API with explicit Events
authority in both the standing rule and case. They cover same-organisation
emitters in transactions whose sender or recipient is a proved target wallet.
Full Events reveals whole payloads, potentially including other parties;
lower levels withhold payloads and hashes. Ordinary RPC and Explorer permissions
remain independent. See [Event disclosure](v2-disclosure-events.md) for the
population, privacy and continuation contract.
Full transaction rows include a case-bound `addressId` for an actual in-scope
target participant. It permits detail navigation in a transaction-only case;
it does not grant the separate address-browsing resource.

History-backed protected data is labelled `RETAINED_AT_READ` with a source-basis
digest. It is not a promise that every historical record is retained. Sealed
activity uses its separate `COMPLETE_AT_CUT` contract. Protected reports are
bounded to 4,096 eligible target addresses. A finance summary counts the matching
retained decisions without a total-row cutoff; individual decisions are browsed
separately in pages of up to 100, with the count and observation time shown for
each read. A scope exceeding the address limit fails explicitly.
KYC is explicitly `not_evaluated`. Known-public, unknown and other-organization
addresses do not become protected target data through a counterparty match.

Ordinary Explorer pages use opaque cursors and exact decimal strings. Hidden
amounts are null; missing/private singleton records have the same unavailable
result. Totals that cannot be established for the permitted retained population
are omitted. Token transfers come from qualified token event logs; native-value
transactions and retained internal frames have their respective views. The
selected Indexer supplies candidate enumeration. Every displayed retained
internal frame is checked against the bounded cached parent trace from the
configured node. This verifies displayed frame contents; it does not prove
that ingestion retained every frame.

Both Guard v1 transaction modes retain their existing approval lifetime and
used-approval rules. Native access lists are conservative usable lists, checked
again with the exact returned list; they need not match an optimized backend
list byte for byte. Node signing requires side-effect-free
`eth_signTransaction`; there is no send-first fallback. Deployment-specific captured
participant workflows and live `recordParty` rules are excluded from this
delivery. The optional EVM policy backend remains separate from native V2.

## Rollout and recovery

Drain an instance, select the approved bundle/runtime digest and compatible
operational generations, then restart it. Return it to traffic only after
startup and the deployment's functional probes pass. Repeat for the remaining
instances. There is no application-level claim that different in-memory
configuration revisions across a rolling deployment are one atomic update.
DevOps owns traffic separation and coordinated rollback.

Retain the previous immutable files and their digests for rollback. Rolling
back configuration must not restore old operational SQL snapshots or discard
wallet revocations, used approvals, case revocations or activity spools. Storage
restore and lost-state recovery require the explicit drained recovery/epoch
procedures of each component. Liveness alone does not establish current node,
SQL, observer or index coverage; request-time source and authority checks remain
in force.

## Activating read-grant revisions

A single serving replica using OPS preflight can reload an approved read-grant
revision without a process restart. Start with `--reload-directory` pointing
at an absolute, private, writable, persistent directory. Keep the approved
startup configuration and its referenced files available as the deployment
anchor. The server does not read candidate requests from the network.

Publish the approved Core bundle and the corresponding pinned serving JSON
through the normal release workflow. The SSO runtime, RPC metadata, state
and history files must carry the new manifest digest. Keep their policy
settings the same. Keep both revisions' artifacts available for recovery or
rollback. An approved revision can add, remove, reassign or edit read grants
on existing contracts and groups. With intra-org grant tracing enabled, a
reload must preserve which groups are associated with each contract. Changes
that affect native admission, guard delivery, identity, network or stores use
the stopped deployment workflow.

Read `config.sha256` in the server's `active.json`. Atomically publish
`candidate.json` in the same directory and signal the server with `SIGHUP`.
The candidate contains the absolute path and exact digest of the already
approved serving JSON, plus the active config digest it expects.

```json
{
  "config": {
    "path": "/etc/ops/revisions/next/server.json",
    "sha256": "sha256:NEXT_CONFIG_DIGEST"
  },
  "expectedActive": "sha256:ACTIVE_CONFIG_DIGEST"
}
```

The server fully validates and assembles the candidate before it pauses
admission. It waits for old responses to finish and publishes the validated
selection before serving the new generation. During the pause, requests
receive a retryable 503 and liveness stays available. A rejected candidate
or timed-out drain leaves the current generation active. If the server cannot
confirm the durability of a completed selection rename, it keeps protected
requests unavailable until an operator verifies recovery. The restricted
serving logs report activation success or failure. Do not edit `active.json`.

Rollback submits a new activation request selecting a previously approved
artifact. Each activation invalidates previous Explorer, disclosure, access-log
and finance cursors, including cursors issued earlier by the same bundle.
Existing sessions and stores are reused. After a successful activation the
server verifies and restores the active selection on restart. A new approved
startup deployment with incompatible non-grant changes needs a new empty
reload directory. Fleet-wide activation requires a coordinated traffic drain.
