# CLAUDE.md

## Project Overview

GHP is a GitHub API reverse proxy that issues scoped, auditable tokens (`ghx_`-prefixed) to autonomous coding agents. Single static Go binary, self-hosted.

## Tech Stack

- **Language:** Go 1.24
- **CLI:** cobra
- **Database:** PostgreSQL (production) via pgx, SQLite (development) via modernc.org/sqlite
- **Config:** koanf (YAML + `GHP_` env vars)
- **Metrics:** Prometheus
- **E2E tests:** Playwright (TypeScript, Chromium)
- **Docs:** MkDocs with shadcn theme, built via `uv`

## Build & Development Commands

```bash
# Build
make build

# Run unit tests
make test

# Run tests + go vet
make check

# Lint (requires golangci-lint)
make lint

# Run go vet only
make vet

# Build and start server
make run

# Run database migrations
make migrate
```

### E2E Tests

```bash
cd e2e
npm ci
npx playwright install --with-deps chromium firefox webkit
npx playwright test
```

E2E tests require a running ghp server on `http://localhost:8080` with `GHP_DEV_MODE=true`.

Tests run against Chromium, Firefox, and WebKit by default. To restrict the run
to a single engine (e.g. for fast local iteration), set `PLAYWRIGHT_BROWSER`:

```bash
PLAYWRIGHT_BROWSER=chromium npx playwright test
```

## Project Structure

```
cmd/ghp/          CLI entrypoint (cobra commands: serve, migrate, auth, token, apptoken, webhooks)
internal/
  auth/           GitHub OAuth + session management + rate limiting
  proxy/          Core proxy logic, scope enforcement, token resolution
  server/         HTTP server, routing, API endpoints, access logging, TLS
  token/          Token creation, validation, revocation
  database/       PostgreSQL + SQLite drivers, models, migrations
  crypto/         AES-256-GCM encryption, RSA key operations
  config/         Configuration loading via koanf
  web/            Web UI handlers, templates, static assets, middleware
  webhook/        GitHub webhook ingress: signature verification, embedded NATS JetStream bus, ngrok tunnel
  webhook/relay/  Webhook relay engine (ghp webhooks tail --relay): client-ack replay of stored deliveries to a receiver
  metrics/        Prometheus metric registration
  github/         GitHub App JWT/installation handling
  backend/        Database abstraction interface
  docs/           Embedded MkDocs output
  gitcred/        git credential helper: protocol, encrypted token cache, ghp API client, app resolution
  securestore/    key protectors for the git credential cache (TPM, DPAPI, keychain, file)
e2e/              Playwright end-to-end tests
tools/scoperig/   Scope regression rig (operator tool, not shipped)
rig/              Rig claims, profiles, scenarios and gh query corpus
docs/             MkDocs documentation source
packaging/        Systemd units, default config, install scripts
```

## Metrics & Observability

Detailed metrics collection is a first-class concern. Every significant operation in the request pipeline must be individually instrumented so operators can pinpoint latency sources. All metrics are registered in `internal/metrics/metrics.go` using `promauto` and exposed at the `/metrics` endpoint.

### Decision Pipeline Metrics (`ghp_proxy_decision_duration_seconds`)

The proxy decision pipeline is broken into individually timed stages so that the overhead GHP adds to each request is fully transparent. When adding or modifying request processing logic, **always** instrument the new code path with the appropriate stage timing. The stages are:

| Stage | What it measures |
|---|---|
| `total` | Full pre-forward overhead: arrival to GitHub forward |
| `token_extraction` | Unpacking the Authorization header, identifying ghx_/gha_ prefix |
| `border_policy_check` | Evaluating the token type border policy (block config) |
| `token_resolution` | SHA-256 hash, database lookup, expiry & revocation validation |
| `username_resolution` | Database lookup to resolve GitHub username from internal user ID |
| `scope_parsing` | JSON unmarshalling of repository and permission scope restrictions |
| `scope_enforcement` | Repository allowlist check + permission level verification |
| `github_token_resolution` | Loading, decrypting (or OAuth-refreshing) the real GitHub credential |
| `enterprise_exception` | Evaluating enterprise access restriction exceptions (target match, team gate, identity minting) before header injection |
| `forward_proxy_selection` | Selecting the upstream forward proxy for the outbound request (ruleset lookup: token → app → net → system layers for proxied traffic; control → system for control-plane calls, labeled `token_type="unknown"`) |
| `upstream_roundtrip` | Proxying the upstream GitHub request and streaming the response (network + GitHub processing + response body transfer) |
| `redirect_head_check` | HEAD request to the release redirect target to verify asset availability before issuing a 302 (releases handler only) |
| `graphql_analysis` | Parsing a `/graphql` request body and statically computing its scope and repository requirements (GraphQL handler, scoped tokens only; open-scoped tokens skip analysis and record no sample) |
| `cache_lookup` | Git cache middleware database lookup of the per-repository cache record, deciding whether a git request is served from the local mirror (labeled `token_type="unknown"`; runs before token resolution) |
| `request_body_read` | Buffering the client's `/graphql` request body before analysis (GraphQL handler), or the Git LFS batch body on `github.com` before its operation is mapped; scoped tokens only; includes waiting for the client to upload the body |
| `request_build` | Building the outbound request in `forwardRequest` (URL, request clone, header copy), up to the enterprise exception call |
| `pipeline_other` | Derived, not timed: `total` minus the sum of the stages observed for the same request before `total`. Recorded only for requests that pass through `proxy.Handler.ServeHTTP` (the per-request trace is set there with `metrics.WithDecisionTrace`). A large value means time outside every stage (GC, scheduling, or a new untimed span) |

Labels: `stage`, `token_type` (`proxy` for `ghx_` tokens, `agent` for `gha_` tokens, or `unknown` for pre-resolution stages), `vhost` (`api`, `web` for `github.com`, `codeload`, `lfs` for `lfs.github.com`, `management`, `copilot`, or `unknown` when there is no inbound request, e.g. background control-plane calls).

The vhost is set once on the request context by `newHostDispatch` (`metrics.WithVhost`); `ObserveDecision(ctx, stage, tokenType, dur)` reads it. Always pass the inbound request context (or an outbound request built from it) so the sample lands under the right vhost. Adding the label (#330) breaks queries that match an exact label set; `sum by (...)` queries are unaffected.

When `total` reaches `metrics.slow_decision_threshold` (default 10ms, `GHP_METRICS_SLOW_DECISION_THRESHOLD`, `0` disables), `ObserveDecision` logs one `slow_decision` warn line with `total_ms`, `pipeline_other_ms`, a `<stage>_ms` field per traced stage, `token_type`, `vhost`, `method` and `path`. It never logs the token. Any new stage observed before `total` appears in that line and is subtracted from `pipeline_other` automatically.

Never record a hard-coded zero duration. If a stage does not run on a code path, skip the sample; otherwise time it with `time.Since`.

### Guidelines for new metrics

- **Instrument every decision point.** If code determines whether a request should proceed, be blocked, or be modified, that decision must be timed.
- **Use fine-grained histogram buckets** for internal decision stages (10µs–1s range); extend to multi-second buckets (2.5s–10s) for `upstream_roundtrip` which can exceed 1s on slow networks or under GitHub load. Use default Prometheus buckets for end-to-end request durations.
- **Label cardinality matters.** Avoid unbounded label values (e.g. don't use full paths as labels). Use the existing `ObserveDecision()` and `ObserveProxyRequest()` helpers.
- **Test every metric.** New metrics must have a corresponding test in `internal/metrics/metrics_test.go` that verifies the metric increments correctly.

### Existing metrics

- `ghp_http_request_duration_seconds` / `ghp_http_request_total` — all HTTP requests by backend
- `ghp_client_request_total` — requests by originating client IP (`client`, `backend`, `token_type`, `status`); the `client` label honours only the single forwarded header named by `server.client_ip_header` (empty = peer address)
- `ghp_proxy_request_duration_seconds` / `ghp_proxy_request_total` — proxied GitHub requests with full labels
- `ghp_token_active` / `ghp_token_created_total` / `ghp_token_revoked_total` — token lifecycle
- `ghp_token_scope_rejected_total` — token scope entries rejected at creation/update by `reason` (`unknown_permission`, `invalid_level`)
- `ghp_github_ratelimit_remaining` / `ghp_github_ratelimit_limit` — GitHub rate limit gauges
- `ghp_github_token_refresh_total` — OAuth token refresh attempts
- `ghp_agent_repo_narrowing_failed_total` — installation token mints refused because agent-token repositories could not be narrowed to the installation account, by `reason` (`owner_mismatch`, `malformed`, `lookup_failed`, `empty_login`)
- `ghp_auth_rate_limit_total` — rate limiter rejections
- `ghp_scope_unmapped_denied_total` — scoped-token REST requests denied because no scope rule matched (`token_type`, `method`)
- `ghp_enterprise_exception_total` — enterprise restriction exception matches by outcome (`header_omitted`, `identity_substituted`, `team_denied`, `unauthenticated_denied`, `identity_error`)
- `ghp_management_host_rejected_total` — management host `/api/v3/` and `/api/graphql` requests rejected for lack of a GHP-issued token (`reason`: `anonymous` (401), `native_token` (403))
- `ghp_releases_redirect_head_check_total` — HEAD check outcomes (`found`, `not_found`, `error`) for release redirect targets
- `ghp_forward_proxy_select_total` — forward proxy routing decisions by matched `ruleset` and `layer` (`header`, `token`, `app`, `net`, `system`, `control`, `ambient`, `direct`)
- `ghp_forward_proxy_client_specified_total` — requests routed through a client-specified proxy via `X-GitHub-Proxy-Forward-*` headers (`scheme`, `token_type` labels; gated by `forward_proxy.allow_request_header`)
- `ghp_forward_proxy_rulesets_active` — gauge of enabled forward proxy rulesets compiled into the route table
- `ghp_upstream_sent_bytes_total` / `ghp_upstream_received_bytes_total` — upstream request and response body bytes by `protocol` (`h2`, `http/1.1`, `unknown`) and `vhost`, recorded by the routing transport
- `ghp_upstream_connections_total` — connection used by each upstream request (`protocol`, `vhost`, `result` = `opened`, `reused`; via `httptrace`)
- `ghp_upstream_first_byte_seconds` — histogram of upstream request start (after proxy selection) to first response byte (`protocol`, `vhost`)
- `ghp_passthrough_scope_denied_total` — scoped client-token denials on the `github.com` and `codeload.github.com` vhosts by `vhost` and `reason` (`unmapped`, `repo`, `permission`)
- `ghp_cache_fetch_total` / `ghp_cache_lsrefs_total` / `ghp_cache_warm_total` — cache operation counters
- `ghp_cache_packfile_total` / `ghp_cache_packfile_bytes_total` — packfile response cache hit/miss counts and bytes served
- `ghp_cache_repos_active` — gauge of cache-enabled repositories
- `ghp_cache_request_total` — per-repository git requests with cache outcome (`owner`, `repo`, `result` labels)
- `ghp_cache_eviction_total` — protocol response files evicted by size-limit cleanup (`owner`, `repo` labels)
- `ghp_cache_response_size_bytes` — current total cached protocol response file size per repo (`owner`, `repo` labels)
- `ghp_webhook_received_total` — GitHub webhook deliveries by `event` and `result` (`published`, `duplicate`, `invalid_signature`, `unknown_app`, `bad_request`, `publish_error`, `internal_error`)
- `ghp_webhook_publish_duration_seconds` — JetStream publish + ack latency for webhook deliveries
- `ghp_webhook_ngrok_tunnel_up` — 1 while the embedded ngrok tunnel session is connected
- `ghp_webhook_stream_messages` / `ghp_webhook_stream_bytes` — current webhook stream size (refreshed every 30s)
- `ghp_webhook_subscribers_active` — open webhook subscribers by `kind` (`sse`, `nats`)
- `ghp_webhook_stream_ack_total` — client-ack SSE stream (`ack=client`) outcomes by `result` (`acked`, `ack_error`, `wrong_sequence`, `invalid_session`, `bad_request`, `nak_disconnect`, `nak_shutdown`, `nak_evicted`)

## Coding Conventions

- Standard Go formatting (`gofmt`)
- Table-driven tests using `t.Run()`
- Explicit error handling (`if err != nil`)
- Unit tests colocated with source (`*_test.go`)
- `CGO_ENABLED=0` for all builds (pure Go, no C dependencies)
- Compare GitHub owner, repository and login names with `asciiutil.EqualFold` / `asciiutil.ToLower`, never `strings.EqualFold` / `strings.ToLower` (Unicode folding lets `ſ` match `s` and the Kelvin sign match `k`; #317)
- Configuration via YAML files or environment variables with `GHP_` prefix

### Sentinel Errors

New `Store` interface methods that look up a record by ID should return `database.ErrNotFound` (wrapped via `fmt.Errorf("...: %w", database.ErrNotFound)`) when the record does not exist. Prefer this over plain `fmt.Errorf("not found")` strings. API handlers should map `ErrNotFound` → 404 and other store errors → 500. Some older methods (e.g. `RevokeProxyToken`) predate this convention and use different patterns; align them as they are touched.

### API Input Validation

Validate all user-supplied inputs at the handler level before any store call:

- **IDs:** Validate UUID format up-front and return 400 for malformed IDs. Never let invalid UUIDs reach the database driver (they produce 500s).
- **Numeric IDs:** Reject zero and negative values for GitHub App IDs and similar positive-integer fields (`> 0`).
- **URLs:** Use `validateBaseURL()` — enforce `https` scheme, reject query/fragment/userinfo, normalize trailing slashes.
- **Required fields:** Validate required fields (e.g., `private_key` for app creation) and return 400 with a clear message.
- **Token type guards:** Reject fields that are invalid for the token type (e.g., `app_record_id` on proxy tokens).
- **MaxBytesReader errors:** Always check for `*http.MaxBytesError` via `errors.As` and return 413, not 400. Apply `MaxBytesReader` and decode the body before doing store lookups.

### Partial Updates (PATCH Semantics)

When implementing partial-update API handlers, use pointer types (`*string`, `*bool`, `*int64`) in request structs to distinguish "field omitted" from "field set to zero value". Never use bare `bool` or `int` in update request structs — Go zero values make it impossible to distinguish intentional clears from absent fields. For string fields, only update when the pointer is non-nil (not just when the value is non-empty), so callers can explicitly clear a field to its default.

### Atomicity for Invariant Changes

Operations that enforce cross-record invariants (e.g., "exactly one default app") must be atomic. For SQL backends, use a transaction. For Vault, use check-and-set (CAS) or document the limitation. Never clear the old state before confirming the new state is set — if the second operation fails, the system is left invalid. Pattern: create/update the new record first (with `is_default=false`), then atomically swap the default flag within a single transaction.

### JSON API Response Conventions

- List endpoints must initialize slices with `make([]T, 0)` so JSON encodes as `[]`, not `null`.
- Use distinct JSON field names when two concepts share a word. For example, a database record ID and a GitHub numeric App ID must never both be called `app_id` — use `app_record_id` vs `github_app_id` (or similar) to prevent confusion.

### Test Requirements for New Features

Every new API endpoint or CRUD surface must have:

- Happy-path tests for each HTTP method.
- Key negative-case tests (not found, invalid input, auth/permission failures).
- If a handler uses `r.PathValue()`, tests must either use a mux route or call `req.SetPathValue()` — bare handler calls without path values will panic.
- Test-only helpers (e.g., `NewRegistryWithState`) must live in `_test.go` files, not production code. If a stub is needed in production, it must be safe to call (no nil-pointer panics on any method).

### Store Contract Tests

Every `Store` interface method must have a contract test in `store_test.go` that runs against all backends (SQLite, Postgres, Vault). Contract tests must cover:

- Happy-path round-trip of **every field** on the model (when adding a new field, add an assertion).
- Not-found paths must assert `errors.Is(err, database.ErrNotFound)`.
- Use valid UUIDs (e.g., `uuid.New().String()`) for non-existent record lookups — never use arbitrary strings like `"nonexistent-id"` as Postgres UUID columns will reject them with a driver error.
- Test cleanup (`DeleteApp`, etc.) must assert errors, not silently ignore them.

## Documentation

User-facing documentation lives in `docs/` and is built with MkDocs. When adding or modifying a feature, always update the relevant docs:

- **`docs/admin/configuration.md`** — environment variable table and full YAML reference must include any new config fields
- **`docs/how-it-works.md`** — feature behaviour, detection logic, and security model changes
- **`docs/getting-started.md`** — if the feature affects initial setup or onboarding

Document any known limitations or detection gaps (e.g. protocol version requirements, header dependencies) and explain the trade-off. If a future approach could extend coverage, note it briefly so operators and contributors have context.

### Documentation Accuracy

Docs must match code. When adding CLI flags, API fields, or UI elements:

- Verify the CLI flag actually exists and is wired through before documenting it.
- If docs reference a UI element (e.g., "shown in the admin table"), verify the element is rendered in the template.
- When a field name has different meanings in different contexts, use distinct names and document which is which.

## Database Migrations

SQL migrations live in `internal/database/migrations/` with separate `postgres/` and `sqlite/` subdirectories. Each migration has `*.up.sql` and `*.down.sql` files. Run with `./ghp migrate`.

### Schema Design Rules

- **Foreign keys must specify ON DELETE behavior.** Never leave FK constraints with implicit `NO ACTION`. Choose explicitly: `ON DELETE RESTRICT` (prevent deletion of referenced records), `ON DELETE CASCADE`, or `ON DELETE SET NULL` — and document the rationale. Prefer `ON DELETE RESTRICT` when deletion semantics are unclear; it is safer to block and force the caller to handle cleanup than to silently cascade or null-out references.
- **Enforce uniqueness invariants at the database level.** Application-level invariants (e.g., at most one default app) must be backed by a database constraint such as a partial unique index (`CREATE UNIQUE INDEX ... WHERE is_default = TRUE`). Do not rely solely on application code for uniqueness — concurrent requests and direct DB access can violate it.
- **Upsert statements must use `RETURNING`** to sync the in-memory ID/timestamps with the persisted row. Never generate a new UUID client-side and assume it was inserted — on conflict-update paths the existing row ID must be returned.
- **Migrations must be consistent across backends.** Every schema change in `postgres/` must have an equivalent in `sqlite/` (and vice versa). Constraints, indexes, and ON DELETE behavior must match semantically even if syntax differs.

## Vault Backend

When working on the Vault storage backend (`internal/database/vault.go`):

- **All KV operations must be wrapped in `withRelogin`.** This includes `kvRead`, `kvWrite`, `kvList`, and `kvDelete`. When adding a new KV helper, always wrap it — otherwise the operation will fail permanently after Vault token expiry while other operations recover.
- **Vault API calls must accept and propagate `context.Context`** for cancellation and timeout support. Never use bare `client.Logical().Write(...)` without context.
- **Avoid `json.Marshal` → `map[string]interface{}` round-trips for numeric fields.** This conversion routes all numbers through `float64`, which silently loses `int64` precision for large values (e.g., `RequestCount`). Use `json.Decoder` with `UseNumber()` when decoding into maps, or handle numeric fields explicitly.
- **Error detection for auth failures must use structured error types or HTTP status codes**, not substring matching on error messages (e.g., checking for `"403"` in error text). Error message formats can change across Vault versions.
- **Document concurrency limitations.** Vault KV does not support atomic increments. Read-modify-write patterns (e.g., usage counter updates) are subject to lost updates under concurrent load. Use KV v2 check-and-set (`cas`) with retry loops where accuracy matters, or document that the value is best-effort.

## Web UI

The admin web UI lives in `internal/web/templates/` as Go HTML templates with embedded vanilla JavaScript.

- **No inline JS event handlers.** Never use `onclick="..."` with string concatenation. HTML entity escaping (`esc()`) is not safe for JavaScript string contexts — the browser decodes entities before executing the handler, so quotes can escape the string. Add event listeners programmatically via `addEventListener` or use `document.createElement` to build DOM elements.
- **The `api()` helper must check `resp.ok`.** It must throw or return an error object on non-2xx responses. All callers must handle errors with `try/catch` or `.catch()` and render an error state in the UI. Never leave the UI stuck on "Loading..." when an API call fails.
- **Handle async rejections.** `navigator.clipboard.writeText()` and similar async browser APIs can reject. Always add a `.catch()` handler or use `try/await/catch`.
- **Graceful degradation on load.** When an API call fails during page initialization, render an empty or error state rather than leaving the form/table in a partially-initialized "Loading..." state. For multi-select flows (e.g., app selector → installation list), do not call the dependent loader until the parent selector has a valid selection.
- **Client-side validation must match server-side.** If the API requires a field (e.g., `private_key` for app creation), the form must validate it before submission to avoid confusing round-trip 400 errors.

## AppRegistry / Provider Lifecycle

When working on `internal/github/registry.go`:

- **`LoadAll()` and `Reload()` must reset state** (clear the `providers` map and reset `defaultID`) before rebuilding from the store. Stale providers from deleted apps must not persist in memory.
- **Failed provider loads must be cleaned up.** If `loadAppLocked(app)` fails, remove the provider entry from the map and do not set it as default.
- **Detect multiple defaults.** If more than one app has `is_default=true`, pick deterministically (e.g., by `created_at`) and log a warning. Never silently let "last one wins" determine the default.
- **The proxy/resolver must reference `AppRegistry` dynamically** — not capture a single `AppTokenProvider` at startup. Apps created via the admin UI/API must take effect without a server restart. Always wire `appRegistry` as the `appTokenProvider`, even when the registry is initially empty.
- **Distinguish "no apps in store" from "apps exist but none loaded."** Expose both `Count()` (loaded providers) and `TotalApps()` (store records). Config-based fallback should only activate when the store genuinely has zero app records and `LoadAll` succeeded — never as a silent fallback when apps failed to load.
- **Reject agent token creation when no usable provider exists.** If `TotalApps() > 0` but `Count() == 0` (all apps failed to load), return 503 rather than creating tokens that will fail at use-time.

## GraphQL Scope Mapping

`internal/proxy/graphql.go` enforces token scopes on `/graphql` requests via static analysis. The analyzer is **deny-by-default**: any field it cannot classify against the curated tables below produces a 403. When a legitimate query is rejected, the fix is almost always to add the field name to the right table — not to relax the analyzer.

### The tables

| Table | Purpose | Add to it when… |
|---|---|---|
| `alwaysAllowedFields` | Metadata fields that need no scope (names, ids, urls, timestamps, pagination helpers, the bare root selectors `viewer`/`repository`/`organization`/`user`, etc.) | The field exposes only metadata that GitHub returns under any installation's metadata read. |
| `fieldScopeRequirements` | Maps a query/read field name → `{permission, level}`. | The field exposes a permission-gated **read** resource (e.g. `pullRequests` → `pull_requests:read`, `discussions` → `discussions:read`). |
| `mutationScopeRequirements` | Maps a top-level mutation name → `{permission, "write"}`. | A new mutation surfaces (e.g. `createIssue` → `issues:write`). Unmapped mutation root fields are denied — the proxy never grants a write scope it can't classify. |
| `crossRepoAnywhereFields` / `crossRepoRootOnlyFields` | Field names that can leak data from outside the repository allowlist (`search`, `viewer.repositories`, root-level `node(id:)`, …). `*RootOnly` is for names that are cross-repo only at the operation root (e.g. `node`/`nodes`/`resource`); nested `Connection.nodes` is a benign helper and lives in `alwaysAllowedFields`. | The field can return repositories/objects the analyzer cannot statically pin to a `repository(owner, name)` selection. Repo-scoped tokens are rejected when any cross-repo field appears. |
| `metadataOnlySubtreeFields` / `metadataSubtreeLeaves` | Fields whose result can belong to another repository (`headRepository`, `headRepositoryOwner`, `parent`, `subIssues`, `blockedBy`, `blocking`, `closedByPullRequestsReferences`; #339). Beneath them only `alwaysAllowedFields` entries and the scalar leaves in `metadataSubtreeLeaves` (`number`, `state`, `title`) may appear; anything else is recorded as cross-repo `<subtree>.<field>`. | A new field returns an object (fork, owner, linked issue) that can sit outside the pinned repository but gh needs its metadata. Add a leaf to `metadataSubtreeLeaves` only when a gh command needs it, and document the disclosure. |
| `crossRepoParentAwareFields` | Connections that span repositories unless their immediate parent is a pinned `repository(owner, name)` (`issues`, `pullRequests`, `issueComments`, `commitComments`; #340). | A connection exists on both `Repository` and `User`/`Organization`/`Viewer` and the user-level form returns data from every repository. |
| `typeConditionScopeRequirements` | Maps a fragment type condition beneath a root lookup (`rootLookupFields`: `node`, `nodes`, `resource`, `search`) → `{permission, "read"}` (e.g. `Issue` → `issues:read`, `Repository` → `metadata:read`). Interfaces such as `Node` are deliberately absent. | A client needs a root lookup to read a concrete object type that is not yet mapped. Unmapped type conditions are denied. |

### How the analyzer decides

For each field walked:

1. **Root object lookup** (non-mutation, `atRoot==true`, name in `rootLookupFields`: `node`, `nodes`, `resource`, `search`): never consults `alwaysAllowedFields` or `fieldScopeRequirements` (#324). At the result position (the field's own selection set; for `search`, under `nodes` and `edges { node }`) every fragment — inline or named — must have a type condition in `typeConditionScopeRequirements`, and that scope is recorded. Fragments with no type condition are transparent. Only `id` and `__typename` may be selected outside a fragment. No mapped fragment, an unmapped type condition, or any other direct field → unknown (denied). Fragment bodies are walked by `walkGatedBody`: a fragment nested directly in the body (inline or named) must have the same type condition or is gated through the table too (its scope added; interface/unmapped → unknown); fields are walked as ordinary nested selections. Nested `Connection.nodes` is unaffected. The names stay in the cross-repo tables, so repo-scoped tokens still deny.
2. **Mutation root field** (mutation operation, `atRoot==true`): `__typename` needs no scope. Otherwise looked up in `mutationScopeRequirements`. Hit → record the scope. Miss → flagged as unknown (denied). A mutation with no mapped field (e.g. only `__typename`) is still denied by the verdict's mutation checks.
3. **Otherwise** the field is checked against the tables in this order:
   1. `alwaysAllowedFields` — pass with no scope requirement.
   2. `fieldScopeRequirements` — record the scope.
   3. **Scalar leaf** (no selection set): permitted at non-root; denied at root (no parent scope to gate it).
   4. **Object-typed field** (has a selection set) that fell through all of the above: flagged as unknown (denied).
4. **Cross-repo check** runs in parallel — `crossRepoAnywhereFields` always; `crossRepoRootOnlyFields` only when `atRoot==true`. The walk also carries a `walkCtx` (immediate parent field name, whether that parent is a pinned `repository(owner, name)` lookup, and the enclosing metadata-only subtree). Fragments pass it through unchanged. `checkCrossRepoContext` applies two parent-aware rules: (a) **metadata-only subtree** — beneath a `metadataOnlySubtreeFields` entry, a field not in `alwaysAllowedFields` (and not a `metadataSubtreeLeaves` scalar leaf) is cross-repo `<subtree>.<field>`; (b) **parent-aware connections** — a `crossRepoParentAwareFields` name whose parent is not a pinned repository lookup is cross-repo `<parent>.<field>` (a bare `Issue.repository` is not pinned). Both rules only add cross-repo entries; scope and unmapped classification still run, so permission-only tokens are unaffected.
5. **Repository pinning** — `repository(owner, name)` records the repo when each argument is either a **literal string** or a **variable `$v` declared as `String`/`String!` (not a list) whose member in the request's `variables` object is a JSON string**. Anything else sets `hasUnpinnedRepositoryLookup`, which fails the request for repo-scoped tokens: a missing argument; a variable that is undeclared, has another type, is absent from `variables`, or is `null`/number/boolean/array/object. Operation default values are never used. The request envelope is parsed strictly by `parseGraphQLEnvelope` (never by encoding/json struct-tag matching, which folds case and Unicode): every top-level key must be exactly `query`, `operationName`, `variables` or `extensions`, with no duplicates, else 400. No variable resolves when the `variables` object has duplicate keys or the document has more than one operation (`resolveVariables`). The body analysed is the body forwarded, byte for byte. A bare `repository` with **no arguments** (e.g. `Issue.repository`) is a nested type accessor, not a lookup, and is ignored.
6. **Introspection-only operations** (#342) — when every root selection of a query (fragments expanded) is `__type`, `__schema` or `__typename`, the analysis sets `introspectionOnly` and `graphQLVerdict` skips the "must reference repository(owner, name)" requirement for repo-scoped tokens. Every other check (unmapped fields under `__type`, cross-repo, allowlist) still applies, and any other root field restores the requirement. Do not extend this to other root fields.

The lookup is **by field name only** — the analyzer doesn't load GitHub's SDL. Where the same name on different parent types could mean different things, err toward the stricter scope.

### Workflow when a query is denied

The 403 response names the fields the proxy could not classify (capped at `maxRenderedFieldNames` entries). To allow it:

1. Identify the field from the message — `unmapped fields: <name>` or `cross-repository fields: <name>`.
2. Decide which table fits per the table above. When in doubt, prefer the **stricter** mapping; demoting later is cheaper than an unintended bypass.
3. Add the entry to the right map in `internal/proxy/graphql.go` (alphabetical within its section).
4. Add a test in `internal/proxy/graphql_test.go`. Existing patterns to copy:
   - `TestAnalyzeGraphQLRequest_PullRequestRequiresScope` — analyzer-level scope assertion for a query field.
   - `TestAnalyzeGraphQLRequest_MutationRequiresWriteScope` — analyzer-level scope assertion for a mutation.
   - `TestServeHTTP_GraphQL_PermissionScoped_*` — handler-level allow/deny.
   - `TestServeHTTP_GraphQL_RepoScoped_*` — handler-level repo enforcement (use these for cross-repo additions).
5. Do **not** widen the analyzer's defaults (e.g. don't allow scalar leaves at root, don't exempt `__*` fields beyond `__typename` at a mutation root, don't drop the `hasUnpinnedRepositoryLookup` check). The deny-by-default posture is the security model — the maps are the lever.

### Things to never silently do

- **Never** add a write-capable field to `alwaysAllowedFields`. That table is metadata-only.
- **Never** add an interface or union (`Node`, `Comment`, `SearchResultItem`, …) to `typeConditionScopeRequirements`, and never let a root lookup fall back to `alwaysAllowedFields`. Only concrete types pin a scope.
- **Never** add a mutation to `fieldScopeRequirements` (it's checked only for non-mutation paths). Mutations belong in `mutationScopeRequirements`.
- **Never** skip the cross-repo classification just because a field also has a scope mapping. A field can require a scope **and** be cross-repo (e.g. `search` requires no specific scope but is cross-repo).
- **Never** loosen `stringArg`/`resolveVariables` beyond the rule in step 4 (for example: using default values, coercing non-string values, resolving variables when keys are duplicated or the document has several operations, relaxing the exact-key envelope check, or analysing a re-encoded body). A repo lookup the proxy cannot resolve exactly as GitHub will can't be allowlist-checked; that's the whole point of `hasUnpinnedRepositoryLookup`.

### When the user-facing docs need updating

`docs/features/token-scoping.md` has a known-limitations section. Update it when:
- A trade-off changes (currently: scalar leaves under always-allowed parents are not deny-by-default, variable pinning trusts the forwarded `variables` object, repo-scoped GraphQL mutations are not supported, metadata-only subtrees disclose the name/owner of a fork and the number/title/state of a linked issue in another repository, cross-repo rules match only the field name and its immediate parent).
- A new class of field is added that operators may run into (e.g. a new cross-repo field).

## CI

PRs trigger the Test workflow (`.github/workflows/test.yml`):
1. Go unit tests + binary build
2. Playwright E2E tests against a live server with SQLite backend
