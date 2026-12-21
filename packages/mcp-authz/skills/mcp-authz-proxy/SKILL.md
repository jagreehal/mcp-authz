---
name: mcp-authz-proxy
description: Puts mcp-authz in front of an MCP server you reach only by URL with createMcpProxy, serving a policy.ts compiled against the contract mcp-contract recorded, and covers skills, tasks, calls that ask for input or a file, portals, code mode, token exchange, provider sign-in, the serve config and policy diffs in CI. Use when you cannot change or wrap the upstream server and need per-caller permissions, approval and audit on it.
---

# mcp-authz: `createMcpProxy` for URL-only upstreams

The proxy verifies each caller's token, runs the policy, filters listings,
holds the upstream to its recorded definitions, and forwards permitted calls
with a service credential.

## Steps

### 1. Record the upstream

```bash
npx -y mcp-contract record contracts/cases.jsonc \
  --url https://vendor.example.com/mcp --header 'Authorization: Bearer ${UPSTREAM_TOKEN}'
```

This creates `contracts/` and writes `cases.jsonc` and `cases.schema.json`.
`${UPSTREAM_TOKEN}` is read from the environment and never written down.

### 2. Write the policy

```ts
// policy.ts
import { definePolicy } from 'mcp-authz';

export default definePolicy({
  version: 1,
  roles: { reader: ['cases:read'], admin: ['cases:read', 'cases:admin'] },
  rules: [
    { id: 'staff', match: { issuer: 'https://auth.acme.com', domain: 'acme.com' }, role: 'reader' },
    { id: 'ops', match: { issuer: 'https://auth.acme.com', claim: { groups: 'ops' } }, role: 'admin' },
  ],
  servers: {
    // The key is the server name: the contract is contracts/cases.schema.json.
    cases: {
      tools: {
        get_case: 'cases:read',
        close_case: { permission: 'cases:admin', approval: 'always' },
        refund: { permission: 'cases:admin', approval: { when: [{ argument: 'amount', above: 20 }] } },
        delete_case: false,
      },
      resources: { case: 'cases:read' },
      // Each skill costs one permission for every file in its folder. No approval.
      skills: { 'case-triage': 'cases:read' },
    },
  },
});
```

Prices and conditions are described in the mcp-authz-permission-map skill. A
misspelt permission in `servers` fails to compile.

### 3. Check without a server

```bash
npx mcp-authz check policy.ts   # reads contracts/<server>.schema.json beside policy.ts
```

Use `--contracts <dir>` when the records live elsewhere. Fix every error before
deploying; the proxy refuses to start on the same errors.

### 4. Compile at startup and serve

```ts
import { compileOrThrow } from 'mcp-authz';
import { createMcpProxy } from 'mcp-authz/proxy';
import cases from './contracts/cases.schema.json' with { type: 'json' };
import policy from './policy.js';

// Top-level await: a broken policy or stale contract fails the boot.
const compiled = await compileOrThrow({ policy, contracts: { cases } });

export default createMcpProxy({
  resourceServerUrl: new URL('https://mcp.acme.com/mcp'),
  oauthMetadata: {
    issuer: 'https://auth.acme.com',
    authorization_endpoint: 'https://auth.acme.com/authorize',
    token_endpoint: 'https://auth.acme.com/token',
    response_types_supported: ['code'],
  },
  verifier: { jwksUri: 'https://auth.acme.com/.well-known/jwks.json' },
  compiled,
  server: 'cases',
  upstream: { url: 'https://vendor.example.com/mcp', bearer: process.env.UPSTREAM_TOKEN!, timeoutMs: 30_000 },
  onApproval: async (request) => askOnSlack(request),
  onAudit: (event) => auditLog.write(event),
  onDecision: (event) => auditLog.write(event),
});
```

The JSON import needs `"resolveJsonModule": true` in tsconfig. Pass the
imported `.schema.json` as it is. When the policy is data (a JSON file, an env
var, a row), use `parsePolicy(document, ['cases:read', 'cases:admin'])` in place
of the import: `definePolicy` on imported JSON does not compile, because
TypeScript widens its strings.

`mcp-authz/proxy` is a separate entry: the main entry does not re-export it.

## What the proxy enforces

- **MCP 2026-07-28 only.** A non-POST is a 405. A request without valid
  `Mcp-Method`/`Mcp-Name` routing headers, or with headers that disagree with
  the body, is a 400. Clients that open with the 2025 `initialize` handshake
  cannot connect.
- **Known methods only.** `server/discover`, `ping`, the four list methods,
  `skills/list` and the cancel and progress notifications pass. `tools/call`,
  `prompts/get`, `resources/read`, `skills/get`, `resources/directory/read`,
  `completion/complete` and `subscriptions/listen` are priced. `tasks/get`,
  `tasks/update` and `tasks/cancel` reach only the caller's own tasks.
  Anything else is a 400 with `-32601`.
- **Skills by folder.** `skills/list` shows a skill only to a caller holding
  its price. Every file under the skill's folder costs that price, a `..`
  segment is refused, and each file read must match the digest
  `mcp-contract record` wrote, or the caller gets `-32010`.
- **Tasks bound to their caller.** A `tools/call` answered with
  `resultType: "task"` records who started it. Any other caller asking about
  that `taskId` gets `Invalid params: no task '<id>'.` and the upstream is not
  asked. A finished task's result is screened like a tool answer.
- **Sealed `requestState`.** When a tool call answers `input_required` or
  `upload_required`, the client gets a signed copy of the upstream's state,
  bound to the caller and the exact arguments. A retry with any other state is
  a 400 with `-32602`. A priced approval is asked for each round, with the
  answers in `request.inputResponses`, and for `tasks/update` to a task such a
  tool started. File bytes go straight to the upstream's upload URL.
- **Unpriced means unreachable.** A capability the policy does not price is
  refused, so an upstream that adds a tool gets nothing from your credential.
- **Definitions held to the record.** A capability whose live definition
  differs from the record is dropped from listings (with a `console.warn`
  naming the fields) and its calls get a 403. A capability not verified in the
  last 60 seconds is re-listed before the call runs. Changed `server/discover`
  instructions are removed.
- **Arguments and answers screened.** Arguments that fail the recorded
  `inputSchema` are a 400 before the upstream runs. `structuredContent` that
  breaks the recorded `outputSchema` is withheld and replaced with an `isError`
  result. Text addressed to the model gets a notice prepended; the data is not
  edited.
- **Resources by URI.** A read needs the permission (and scope) of every
  recorded URI or template that covers it.
- **Private listings.** Filtered listings carry `Cache-Control: private, no-store`.
- **Credential swap.** The caller's `Authorization` and `Cookie` never reach
  the upstream. `/health` reports counts, never the upstream address.
- **No retries.** The caller's disconnect aborts the upstream request; past
  `upstream.timeoutMs` the answer is 504.

## Options you will reach for

| Option                                                                | Default   | Purpose                                                                      |
| --------------------------------------------------------------------- | --------- | ---------------------------------------------------------------------------- |
| `upstream.bearer`                                                     | required  | A string, or `(principal, caller) => key` to give readers a read-only key    |
| `upstream.timeoutMs`                                                  | none      | 504 past it                                                                  |
| `upstream.fetch`                                                      | `fetch`   | `createTracedFetch()` from `mcp-authz/otel` to carry the trace               |
| `onApproval`                                                          | none      | Required when any price has `approval`                                       |
| `approvalTimeoutMs`                                                   | 45000     | Silence becomes a refusal                                                    |
| `maxRequestBytes`                                                     | 1 MiB     | Caps each request; tool answers are held up to the larger of this and 16 MiB |
| `requiredScopes`                                                      | `['mcp']` | Baseline scopes every token must carry                                       |
| `capabilityScopes`                                                    | none      | Step-up scopes by label: `{ 'resource:case': 'cases:sensitive' }`            |
| `dpop`                                                                | none      | `'required'` demands DPoP-bound tokens                                       |
| `tasks`                                                               | memory    | A `TaskStore` (`get`, `set`) shared by every instance                        |
| `requestStateKey`                                                     | random    | 32+ characters, the same on every instance, or retries fail on another one   |
| `onAudit`, `onAuditError`, `onDecision`, `onSecurityEvent`, `emitter` | none      | See the mcp-authz-audit and mcp-authz-otel skills                            |

A refused approval returns HTTP 403 with JSON-RPC `-32003`
`<name> was not approved: <reason>`, with `error.data.reason` set to
`approval_refused`, `approval_timeout` or `approval_unavailable`, and an audit
event with `phase: 'refused'`.

## Sign-in through a provider

For Google, Microsoft, Okta, Clerk or GitHub tokens, with no authorization
server of your own:

```ts
import { google, providerLogin } from 'mcp-authz/login';

const provider = google({ clientId: process.env.GOOGLE_CLIENT_ID! });

export default createMcpProxy({
  resourceServerUrl,
  ...providerLogin(provider, { resourceServerUrl }), // oauthMetadata and tokenVerifier
  requiredScopes: provider.scopes,
  compiled,
  server: 'cases',
  upstream,
});
```

`microsoft()` and `clerk()` cannot prove a token was issued for this server, so
`providerLogin` throws unless you pass `allowUnboundTokens: true`. Verified
tokens are cached for `cacheMs` (default 60000); pass `0` to ask the provider
on every request.

## Several upstreams: `createPortal`

```ts
import { createPortal, withCodeMode } from 'mcp-authz';
import { authenticatorFor, createMcpProxy } from 'mcp-authz/proxy';

const shared = { resourceServerUrl, oauthMetadata, verifier, compiled };
const authenticate = authenticatorFor(shared);

const portal = createPortal({
  compiled,
  authenticate,
  servers: {
    cases: createMcpProxy({ ...shared, server: 'cases', upstream: casesUpstream }),
    billing: createMcpProxy({ ...shared, server: 'billing', upstream: billingUpstream }),
  },
  onServerError: (server, reason) => console.warn(`${server} left out: ${reason}`),
});

// Optional: an execute tool whose scripts call the caller's own tools.
export default withCodeMode(portal, authenticate, { timeoutMs: 10_000, maxCalls: 50 });
```

Tools and prompts appear as `<server>__<name>`. A server that fails a listing
is left out of it and `onServerError` hears why. `createPortal` throws on an
empty `servers` or a server the policy prices nothing on. Code mode runs
scripts in a Node process with `--permission` and no network, files or
timers; each call goes back through the portal, priced and audited.

## Per-user upstream tokens: `tokenExchange`

```ts
import { tokenExchange } from 'mcp-authz';

const upstream = {
  url: 'https://billing.vendor.com/mcp',
  bearer: tokenExchange({
    issuer: 'https://login.vendor.com',
    clientId: 'acme-proxy',
    clientSecret: process.env.BILLING_CLIENT_SECRET!,
    resource: 'https://billing.vendor.com/mcp',
  }),
};
```

Each call exchanges the caller's token (RFC 8693). Add `identityAssertion: {
issuer, clientId, clientSecret }` to go through the caller's IdP first (ID-JAG).
`issuer` and its `token_endpoint` must be https (http only on loopback), and
its metadata must name that exact issuer, or no secret is sent.

## No code: `mcp-authz serve`

```ts
// mcp-authz.config.ts
import { defineConfig, env } from 'mcp-authz/config';

export default defineConfig({
  url: 'https://mcp.acme.com/mcp',
  // policy defaults to mcp-authz.policy.ts, else mcp-authz.policy.json, beside this file
  login: { provider: 'oidc', issuer: 'https://auth.acme.com' },
  servers: { cases: { url: 'https://cases.vendor.com/mcp', bearer: env('CASES_TOKEN') } },
});
```

`npx mcp-authz serve` reads `mcp-authz.config.{ts,mts,js,mjs,json}`, the
policy and `contracts/` beside it, and listens on `port` (default 8000). Two or
more servers make it a portal; `codeMode: { timeoutMs, maxCalls }` adds code
mode. A server takes `exchange: { issuer, clientId, clientSecret }` in place of
`bearer`. Credentials must be `env('NAME')` references, and so must
`requestStateKey`.

`fromConfig({ config, compiled, env, onApproval })` from `mcp-authz/config` is
the same deployment as a fetch handler for Workers or Vercel. It reads no
files. Both refuse to start when `validateDeployment` finds an error: a
non-https URL, a literal credential, a server the policy prices nothing on, or
an unset variable.

## Policy changes in CI: `mcp-authz diff`

```bash
npx mcp-authz diff policy.ts --base origin/main --no-new-access
npx mcp-authz diff policy.ts --base origin/main \
  --config mcp-authz.config.ts --base-config base.config.ts --no-trust-boundary-changes
```

`--base` takes a git ref or a file. At a ref, `diff` reads the policy and its
`contracts/` as they were there. A `policy.ts` that imports anything but
`mcp-authz` and `node:` built-ins is refused at a ref, because those imports
would load as they are now: check the base out and pass `--base` the file, with
`--base-contracts` for its contracts. `--base-config` takes a file: `git show origin/main:mcp-authz.config.ts > base.config.ts`.
`--no-new-access` fails unless the analysis finished and nobody gained access.
`--no-trust-boundary-changes` needs both configs and fails on a changed URL,
login, server URL or credential reference, audit or code mode. `--format`
takes `text`, `json`, `markdown` or `sarif`.

## Failures and fixes

| You see                                                    | Cause                                                   | Fix                                                                         |
| ---------------------------------------------------------- | ------------------------------------------------------- | --------------------------------------------------------------------------- |
| `The policy does not compile: not-recorded ...`            | A priced label the record lacks                         | Fix the name, or `mcp-contract approve contracts/cases.jsonc`               |
| `The policy does not compile: no-contract ...`             | No record passed for a priced server                    | Import its `.schema.json` into `contracts`                                  |
| `createMcpProxy serves only a policy compile() produced`   | `compiled` is not a successful compile result           | Pass the value `compileOrThrow` returned                                    |
| `The compiled policy has no server 'x'`                    | `server` names a server the policy does not price       | Match the key in `servers`                                                  |
| `MCP approval is not configured: ...`                      | A price has `approval` and there is no `onApproval`     | Pass `onApproval`                                                           |
| 413 or a withheld answer on large payloads                 | `maxRequestBytes` (1 MiB) bounds each message both ways | Raise `maxRequestBytes`                                                     |
| A tool vanished from listings with a warning               | Its live definition differs from the record             | `mcp-contract check`, read the diff, `approve`, redeploy                    |
| Scope map rejected at boot                                 | Resource scopes keyed by URI                            | In proxy mode key them by label: `'resource:case'`                          |
| Every Worker request recompiles and refetches signing keys | The proxy is built per request                          | Build it once: `proxy ??= proxyFromEnv(env)`, then `(await proxy)(request)` |
| `its requestState was not issued here` on a retry          | Instances sign with different keys                      | Set the same `requestStateKey` (`env('NAME')` in the config) everywhere     |
| `no task '<id>'` for the person who started it             | Instances keep tasks in their own memory                | Pass every instance one shared `tasks` store                                |
| `Reload failed, still serving bundle ...` on `SIGUSR2`     | The new policy does not compile, or is a `.ts`/`.js`    | Fix it and signal again; restart for a module policy                        |
| `... is not the file recorded for skill:x`                 | The upstream changed a skill file                       | `mcp-contract check`, read the diff, `approve`, redeploy                    |

Related skills: mcp-authz-permission-map, mcp-authz-gate (cheaper when a wrap
hook exists), mcp-authz-audit, mcp-authz-otel, mcp-contract.
