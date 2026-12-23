# mcp-authz

**Give an MCP server per-user permissions without deploying an authorization system.**

A remote MCP **resource server** you put behind Claude (or any MCP client that speaks OAuth). People sign in through your authorization server; a policy decides which permissions they hold; MCP capabilities declare the permission they need, and a caller only ever sees the ones they may use.

This package is the generic shell. Wire TestRail, Jira, Help Scout, or anything else behind it. The downstream service keeps its single service credential, and this decides which person may make it do what.

## Where it fits

Use it when you can reach the server's code, or wrap the builder that makes it, and the callers are people who already sign in somewhere. Dana reads cases, Alice also writes them, and that decision sits next to the handler running the query. You install a dependency, and you run nothing new.

Plenty of good tools solve the neighbouring problems. Take one of them when its row describes you:

| Approach                       | Example                | What you take on                                                       |
| ------------------------------ | ---------------------- | ---------------------------------------------------------------------- |
| MCP gateway                    | agentgateway           | A data-plane component to deploy and keep available                    |
| Gateway plus policy service    | Permit                 | The gateway, and the policy infrastructure behind it                   |
| External decision point        | Cerbos                 | A PDP to run, and a call out to it on every decision                   |
| Relationship-based permissions | Auth0 FGA              | Richer rules than this offers, in a second authorization system        |
| Framework feature              | FastMCP                | Convenience, tied to that framework                                    |
| OAuth plumbing                 | official SDK, mcp-auth | Authentication and resource-server mechanics, with no permission model |
| Embedded dependency            | **mcp-authz**          | One package, and a policy engine that stays small by design            |

Two cases need none of this. A stdio server on one laptop already has the OS account as its boundary. A server where every caller gets identical access wants one service credential and no policy. To have that stdio server show the model fewer tools, [`mcp-contract wrap`](https://jagreehal.github.io/mcp-authz/wrap/) does that with no policy.

### You need one integration seam

Which one you get decides the tool, and the source is not the only seam that
works.

```mermaid
flowchart TD
    Q["How much of the server can you reach?"]
    Q -->|"You write the tools"| A["<b>authz()</b><br/>permissions declared on the capability,<br/>names checked by tsc,<br/>catalogue reconciled at boot"]
    Q -->|"You call somebody else's<br/>builder, and it lets you<br/>wrap the server it makes"| B["<b>gate()</b><br/>a permission map over tools<br/>that were never written for one"]
    Q -->|"All you have is a URL"| C["<b>createMcpProxy</b><br/>record the catalogue,<br/>enforce at the edge"]
```

The middle rung is the one people miss. A package you install, whose tools you
did not write, still works here as long as its builder hands you the server
before returning it. That hook is two lines, it is worth asking an upstream
maintainer for, and [`gate()`](#gateserver-principal-options) shows both
sides of it. Without the hook nothing in this package can help: the SDK keeps a
built server's tool list private, so no code can filter what it never saw.

Writing the server in Python? [`mcp-authz` on PyPI](https://pypi.org/project/mcp-authz/) makes the same decisions on the official Python SDK.

### FastMCP and `canAccess`

FastMCP gates a capability with a predicate:

```ts
canAccess: requireRole('admin');
canAccess: (auth) => auth?.role === 'admin' && auth?.department === 'engineering';
```

That runs, and for one rule in one place it is the right amount of machinery.

A predicate carries no vocabulary. TypeScript cannot derive the permission names from it, startup cannot compare the tools against the roles, and each closure agrees with the others only because you kept them in step by hand. `definePolicy` hands you one object that the compiler reads and that boot reconciles:

- `permission: 'cases:wrtie'` fails `tsc` rather than a request at 3am.
- A tool requiring `cases:delete` that no role grants refuses to boot.
- An administrator edits one file instead of eleven closures.

Twenty tools sharing a vocabulary is where this pays. One tool with one rule is where it does not.

## Deployment

You ship one MCP server process with this library inside it. Claude dials your
public URL. Your authorization server runs login. TestRail or Jira keeps one
service credential. Full stack detail is in the
[docs](https://jagreehal.github.io/mcp-authz/concepts/deployment/).

```mermaid
flowchart LR
    Client["MCP client"] -->|"OAuth login, PKCE"| AS["Authorization server"]
    AS -->|"OIDC login"| IdP["Google Workspace"]
    Client -->|"Bearer token<br/>aud = your MCP URL"| MCP["Your MCP server<br/>mcp-authz"]
    MCP -->|"service credential"| API["Downstream API"]
```

## Who does what

```mermaid
flowchart TD
    Client["MCP client"] -->|"OAuth 2.1, PKCE, resource = MCP URL"| AS["Authorization server"]
    AS -->|"OIDC login"| IdP["Google Workspace"]
    IdP -->|"verified email, hd, groups"| AS
    AS -->|"access token, aud = MCP URL"| Client
    Client -->|"Bearer on POST /mcp"| Lib["mcp-authz"]
    Lib -->|"createServer(principal)"| App["Your handlers"]
```

**We are a resource server, and nothing more.** Verifying tokens is ours.
Registering Claude, showing consent and running PKCE belongs to an authorization
server that already exists. Google cannot fill that role itself: it has no
client registration for your MCP audience, and it will not mint a token whose
audience is your MCP endpoint. WorkOS, Stytch and Auth0 all do both halves,
including Google Workspace login.

## What a request goes through

```mermaid
flowchart TD
    R["POST /mcp"] --> Path{"Path matches<br/>resourceServerUrl?"}
    Path -->|no| E404["404 naming the path<br/>this server does answer on"]
    Path -->|yes| Bearer{"Baseline token valid?<br/>signature, iss, aud, exp"}
    Bearer -->|no| E401["401 + WWW-Authenticate<br/>carrying resource_metadata"]
    Bearer -->|yes| Pol["identityFromAuth → policy<br/>or authorize() → Principal"]
    Pol -->|"no rule matched"| E403["403 forbidden / policy_denied<br/>no Bearer challenge"]
    Pol --> Pre["Classify the request and check<br/>Mcp-Method / Mcp-Name against the body"]
    Pre -->|"headers disagree,<br/>or are missing"| E400["400, before any tool is chosen"]
    Pre --> Perm{"principal.can()<br/>for this capability?"}
    Perm -->|no| E403
    Perm -->|yes| Scope{"Token carries the<br/>capability's scope?"}
    Scope -->|no| E403S["403 insufficient_scope<br/>the client can re-authorise"]
    Scope -->|yes| Ctx["resolve() adds tenant,<br/>credentials, request context"]
    Ctx --> Build["createServer registers only<br/>the capabilities this caller may use"]
    Build --> Ask{"Does this call ask<br/>for a person?"}
    Ask -->|no| H
    Ask -->|"declined, unanswered,<br/>or approved by nobody"| E403A["ApprovalRefusedError,<br/>logged as decision: deny"]
    Ask -->|approved| H["Handler runs, holding the Principal"]
```

Three orderings in there are deliberate. Authentication precedes the body read,
so nobody who cannot present a valid token can make this process parse anything.
Header validation precedes both the permission lookup and scope selection, so an
untrusted `Mcp-Name` can talk its way into neither a cheaper scope nor another
capability's permission. Permission precedes scope, so an unpermitted caller is
never prompted to re-authorise for an action your policy will refuse anyway.

## Install

```bash
pnpm add mcp-authz @modelcontextprotocol/server
# optional Node helper:
pnpm add @modelcontextprotocol/node
```

Requires Node.js 24 or newer.

## Point your authorization server at it

Five steps, in order. Step 2 is the one people skip, and its failure is the
confusing kind: the client completes the whole OAuth flow, receives a valid
token, and then never sends it.

1. **Settle the public URL.** `resourceServerUrl` has to be the URL clients
   dial, path and all. The library publishes RFC 9728 metadata at
   `/.well-known/oauth-protected-resource/mcp` for an `/mcp` path and names that
   same URL as `resource`. A client that reads a different host there declines
   to attach its token, and nothing in the logs says "wrong host".

2. **Register that URL at your AS as a resource identifier, with RFC 8707
   resource indicators enabled.** The client sends
   `resource=https://mcp.acme.com/mcp`, and your AS has to mint a token whose
   `aud` equals it. Auth0 models this as an API with an audience; WorkOS and
   Stytch expose it as the MCP resource server settings. Without it you get a
   perfectly signed token that this library refuses with 401.

3. **Define the scopes.** The baseline is whatever you pass to `requiredScopes`
   (default `mcp`), plus one scope for each entry in `toolScopes` or
   `capabilityScopes`, such as `write`. Grant them to the client. The library
   advertises the full set as `scopes_supported` in the resource metadata.

4. **Decide how clients register.** Prefer an AS that supports CIMD. If yours
   only offers DCR, publish `registration_endpoint` in `oauthMetadata`, and
   treat it as a stopgap: DCR is deprecated in this protocol revision.

5. **Check the claims your rules need.** `iss`, `sub`, `aud` and `exp` are
   always required. Any `email` or `domain` rule also needs `email` and
   `email_verified: true`. To match a Workspace, match the `hd` claim
   (`claim: { hd: 'acme.com' }`), so the AS has to pass it through from Google.

Then hand the library the issuer and let it read the rest:

```ts
const fetch = createMcpFetch({
  resourceServerUrl: new URL(process.env.MCP_PUBLIC_URL!),
  oauthMetadata: await discoverOAuth(process.env.OAUTH_ISSUER!),
  policy,
  createServer,
});
```

Add `https://mcp.acme.com/mcp` in Claude as a custom connector and sign in.

### When it does not work

| Symptom                                                | Cause                                                                        |
| ------------------------------------------------------ | ---------------------------------------------------------------------------- |
| Login succeeds, then the client never attaches a token | `resourceServerUrl` is not the URL the client dialled (step 1)               |
| 401 on every call, signature verifies fine             | `aud` is not your MCP URL (step 2), or `iss` does not match                  |
| 401 for some people only                               | `email_verified` missing or false, or `hd` outside your Workspace            |
| 403 `forbidden/policy_denied`                          | The token is fine and no rule matched. Working as designed                   |
| 403 `insufficient_scope`                               | Permission granted, token lacks the capability's scope. Client re-authorises |

## API

### `createMcpFetch(options)`

Returns `(request: Request) => Promise<Response>`.

| Option              | Purpose                                                        |
| ------------------- | -------------------------------------------------------------- |
| `resourceServerUrl` | Public URL Claude reaches, e.g. `https://mcp.acme.com/mcp`     |
| `oauthMetadata`     | Your AS's RFC 8414 fields, or `await discoverOAuth(issuer)`    |
| `verifier`          | Built-in JWT/JWKS verification and claim options               |
| `tokenVerifier`     | Custom SDK verifier, including opaque-token introspection      |
| `identityFromAuth`  | Map custom `AuthInfo` to an `Identity`                         |
| `requiredScopes`    | Baseline scopes (default `['mcp']`)                            |
| `toolScopes`        | Declarative tool name → scope(s) for safe step-up              |
| `capabilityScopes`  | Tools, prompts and resource URIs → scope(s)                    |
| `supportedScopes`   | Additional scopes advertised in resource metadata              |
| `scopesForRequest`  | Advanced `(request, trustedRoute) => scopes` resolver          |
| `policy`            | `definePolicy(...)`; matching no rule is HTTP 403              |
| `authorize`         | Async alternative to `policy` for external entitlements        |
| `resolve`           | Optional: `(identity, principal) => context` to enrich context |
| `onDecision`        | Awaited allow/deny decision sink                               |
| `createServer`      | `(context) => McpServer` once per request; see `authz`         |
| `permissions`       | Optional: the boot-time map, when a factory of yours hides it  |
| `maxRequestBytes`   | Cap on the post-auth body read that names a capability. 1 MiB  |
| `legacy`            | 2025 handling; strict `reject` by default                      |

**`legacy` needs care.** The SDK client 2.0.0 still opens with an `initialize` handshake, and
2026-07-28 removed it (SEP-2567) — so from this handler's side every client shipping today is a
legacy client, and the default `reject` turns all of them away. A deployment real clients must
reach wants `legacy: 'stateless'` until a client ships without the handshake. The refusal says
so itself rather than returning a bare protocol error. The gate applies identically on both
paths; `src/e2e.story.test.ts` drives a real client through each.

`MCP_PUBLIC_URL` / `resourceServerUrl` **must** be the URL clients actually reach. Advertise anything else and a conforming client will not attach its token to a resource it was not issued for.

### `discoverOAuth(issuer)`

```ts
oauthMetadata: await discoverOAuth('https://auth.acme.com'),
```

Reads the endpoints off the authorization server rather than out of a config file,
including `jwks_uri`, which leaves the `verifier` block optional. It tries the RFC
8414 location first and the OIDC one second, because Auth0 and Google publish only
the latter. A document declaring a different issuer is refused: its endpoints would
send your users somewhere else to sign in.

The cost is a fetch during boot. An AS that is down now stops your deploy rather
than only your logins, so keep passing `oauthMetadata` by hand if you would rather
own that trade.

The built-in JWT verifier requires `email_verified: true` by default before
email or domain rules can run. Use `verifier.emailVerifiedClaim` for a
provider-specific assurance claim, or explicitly set `requireEmailVerified:
false` only when the issuer contract guarantees the email another way. For
opaque tokens, pass any SDK-compatible `tokenVerifier` plus `identityFromAuth`.

An agent that signs in as itself, with an OAuth client-credentials token,
carries a `sub` and no email. Set `verifier.requireEmail: false` to accept it,
and name its `sub` in a rule to grant it roles. Email and domain rules never
match it and `allowedDomain` refuses it, but a rule with no `match` admits it.

### `definePolicy(spec)`

```ts
import { definePolicy } from 'mcp-authz';

const policy = definePolicy({
  roles: {
    reader: ['cases:read'],
    editor: ['cases:read', 'cases:write'],
    admin: ['*'],
  },
  rules: [
    { match: { domain: 'acme.com' }, role: 'reader' },
    { match: { email: 'alice@acme.com' }, role: 'editor' },
    { match: { claim: { 'org.groups': 'qa-leads' } }, role: 'editor' },
    { match: { sub: 'auth0|left-last-march' }, deny: true },
  ],
});

export type Permission = PermissionOf<typeof policy>; // 'cases:read' | 'cases:write'
```

Match on `issuer`, `sub`, `email`, `domain`, or any verified `claim` (dotted paths; a scalar
must equal, an array must contain). Every matching rule applies and the permissions
union; one `deny` match wins over all of them.

Email and domain rules match only when the identity mapper marked the email as
verified. Stable identities are the pair `(issuer, sub)`, not `sub` alone; include
`issuer` in a rule when one policy accepts identities from multiple issuers.

**Matching no rule means no permissions**, and there is no setting to change that.
A default that can be widened eventually is, and the failure is silent.

Written as a literal above, permission names become a string-literal union:

```ts
tool(
  'update_case',
  {
    permission: 'cases:wrtie',
    //          ^^^^^^^^^^^^^
    // Type '"cases:wrtie"' is not assignable to
    // type '"cases:read" | "cases:write"'.
  },
  updateCase,
);
```

A policy TypeScript cannot see into goes to `parsePolicy`, which runs the same
checks and types the result by the permission names you pass:

```ts
const policy = parsePolicy(JSON.parse(process.env.MCP_POLICY!), ['cases:read', 'cases:write']);
```

A role or price naming anything else fails at boot. The library reads neither
the environment nor the filesystem: how an application loads configuration is
the application's business.

The full runtime shape is validated at startup: catalogues, roles, permission
strings, rules, match fields and claim values. Malformed JSON cannot survive
boot and become a request-time 500.

For a wildcard-only policy, declare the concrete vocabulary so permission
names remain compile-time checked:

```ts
const policy = definePolicy({
  permissions: ['cases:read', 'cases:write'],
  roles: { admin: ['*'] },
  rules: [{ match: { email: 'admin@acme.com' }, role: 'admin' }],
});
```

### `authz(policy)`

One call binds everything to one policy. Each builder accepts only a permission that
policy can grant, so `cases:wrtie` is a build error in all three.

```ts
const { tool, prompt, resource, server } = authz(policy);

const createServer = server(
  [
    tool(
      'update_case',
      {
        permission: 'cases:write',
        inputSchema: z.object({ id: z.string(), title: z.string() }),
        audit: ({ id }) => `case:${id}`,
      },
      async ({ id, title }, { principal }) => renameCase(id, title, principal),
    ),

    // A prompt is a tool call somebody else composed, so it costs what that
    // call costs. A resource is read-only to MCP and still the whole case list.
    prompt('triage_case', { permission: 'cases:write', argsSchema }, walkThroughRename),
    resource('cases', { permission: 'cases:read', uri: 'cases://all' }, readCases),
  ],
  { name: 'acme', version: '1.0.0', onAudit: (event) => log.info(event) },
);
```

Whatever the caller lacks the permission for is **never registered**, so it is absent
from `tools/list` and there is no per-handler check to forget. Skipping the list and
naming an unregistered prompt is refused before dispatch with the same `403
forbidden / policy_denied`, and that denied attempt reaches `onDecision`. A probe
for a capability somebody was never shown is exactly the one worth having in a log.
OAuth scopes do not affect visibility: a permitted capability remains visible when
the current token needs step-up.

`onAudit` emits `attempt`, followed by `success`, `failure` or `refused`, with
identity, capability, permission, resource, timestamp and duration. The server
awaits each write. A rejected `attempt` write stops the handler before it runs.
A terminal write happens after the action has reached its result, so its failure
cannot change that result. Set `onAuditError` to send the failed event and error
to your retry queue or operator alert.

The boot-time check keys prompts and resources as `prompt:triage_case` and
`resource:cases`, so a prompt sharing a tool's name stays its own entry. A server
advertises only the kinds it actually has.

Each handler takes the tool's arguments and a context carrying the `Principal` the
policy produced:

| Field             | What it holds                                                  |
| ----------------- | -------------------------------------------------------------- |
| `issuer`          | Exact token issuer; key durable identity with `sub`.           |
| `sub`             | Token subject, unique only within its issuer.                  |
| `email`           | Verified email when the issuer supplies one.                   |
| `domain`          | Workspace domain, when the AS passes `hd` through.             |
| `client`          | The OAuth client acting for the caller, with `trustClientId`.  |
| `actor`           | The token's `act.sub`: the agent acting for `sub` (RFC 8693).  |
| `roles`           | Names of the roles that matched.                               |
| `permissions`     | What those roles grant.                                        |
| `can(permission)` | Honours a `*` grant, so ask this instead of reading the array. |

A handler never checks the permission it declared, because `server` checked it before
registering. Call `can` when one handler branches on a second permission, such as
returning extra fields to an admin.

### Where the audit events go

The downstream API sees one service account. These events are the only record
tying a person to an action, so they are worth sending somewhere a security team
already looks — their SIEM, their warehouse, the log pipeline behind their
dashboards. There is no sink to configure and no adapter to install: each hook is
a function, and the useful ones are one line.

```ts
onAudit: (event) => logger.info(event),          // structured log → wherever it already ships
onAudit: (event) => db.insert(auditLog).values(event),
onDecision: (event) => logger.warn(event),
```

**Wire both.** `onAudit` sees calls that were permitted. `onDecision` sees the
refusals — including somebody naming a capability they were never shown, which is
the single most interesting line in the whole log. They are separate hooks because
they happen in different places: one wraps the handler, the other answers the
request before dispatch.

**Keep third-party HTTP off the hot path.** The `attempt` write is awaited, and
rejecting it stops the call before it runs — that is what makes the trail
fail-closed, and it means a webhook here puts somebody else's uptime in front of
your tools. Write locally, ship asynchronously; if you must call out, do it from
`onAuditError`, or from the terminal events, which cannot change a result that has
already happened.

**Three fields exist for the reader, not the caller.** `callId` is the same on
both events of one call and different for every other, so a store can join an
attempt to its outcome without guessing from timestamps. `domain` is the verified
Workspace domain — the nearest thing to an organisation this can prove, so key one
by `(issuer, domain)`. `emitter` names the deployment, and it is the one you have
to set yourself:

```ts
server(definitions, { name: 'cases', version: '1.0.0', emitter: 'cases-prod', onAudit });
createMcpFetch({ ..., emitter: 'cases-prod', onDecision });
```

Set the same value in every entry point of one deployment, or a reader cannot tell
that a refusal and a call came from the same place. Left unset the field is absent
rather than guessed. With those three, "what does this org use, and who used it"
is a group-by rather than a schema migration.

**Every event says what it is.** `mcp_authz.audit.v1` and
`mcp_authz.decision.v1` share half their fields and land in the same store, often
for years, so each carries its own `type`. Query on that rather than on which
fields happen to be present:

```ts
onAudit: (event) => sink.write({ ...event, index: event.type }); // event.type is a literal union
```

A new optional field does not move the `v1`. Changing what an existing field means
does, because a stored query cannot tell that apart.

There is no dashboard here, and there should not be: it would mean storage,
retention, its own authentication and a tenancy model, competing with the tool
your security team already pays for. The events are JSON with a stable shape —
send them there.

### OpenTelemetry (`mcp-authz/otel`)

`mcp-authz/otel` writes audit and decision events onto the active span. It
depends on `@opentelemetry/api` alone, so the same sinks run on Node and on
Workers. You initialise the SDK yourself, with
[autotel](https://www.npmjs.com/package/autotel) or any OpenTelemetry setup.

```ts
import { init } from 'autotel';
import { instrumentMcpServer } from 'autotel-mcp-instrumentation/server';
import { createOtelAuthzSinks, createTracedFetch } from 'mcp-authz/otel';

init({ service: 'cases-mcp', endpoint: process.env.OTEL_EXPORTER_OTLP_ENDPOINT });
const { onAudit, onDecision } = createOtelAuthzSinks({ hashKey: process.env.AUDIT_HASH_KEY });

const createServer = server(definitions, { name: 'cases', version: '1.0.0', onAudit });
createMcpFetch({
  // …
  onDecision,
  createServer: (ctx) => instrumentMcpServer(createServer(ctx), { networkTransport: 'tcp' }),
});

createMcpProxy({
  // …
  onAudit,
  onDecision,
  upstream: { url, bearer, fetch: createTracedFetch() },
});
```

Spans carry `mcp_authz.audit.*`, `mcp_authz.decision.*` and `security.*`
attributes. With `hashKey` set, subjects, emails and approvers appear as
HMAC-SHA-256 digests, which only someone holding the key can match to a person.
The Python package produces the same digests. Without a key, the sinks leave
those identifiers off the span. WebCrypto computes the digests, so this works on
Workers without `nodejs_compat`. Each sink marks its span for autotel tail
sampling to keep; pass `{ forceKeep: false }` to opt out. Handler error messages
stay off the span unless you pass `{ captureErrors: true }`. `createTracedFetch`
forwards the W3C trace context to the upstream. On Workers, wrap the module with
`wrapModule` from `autotel-cloudflare`.

### Human approval

Some actions want a second person even when the caller is permitted. Declare it
on the capability and the call waits for an answer before it runs:

```ts
tool(
  'delete_run',
  {
    permission: 'testrail:delete',
    // `true` for every call, or a predicate when only some arguments warrant it
    approval: ({ force }) => force,
    audit: ({ id }) => `run:${id}`,
  },
  deleteRun,
);

server(definitions, {
  name: 'acme',
  version: '1.0.0',
  onApproval: async (request) => {
    const reply = await askInSlack('#ops', request); // request carries who, what, and the arguments
    return reply.ok ? { approved: true, by: reply.user } : { approved: false, reason: reply.text };
  },
});
```

`{ approved: true }` will not compile without `by`, and an approval that arrives
naming nobody is refused at runtime as well. The type is the first line and not
the only one: an adapter written in untyped code, or one handing back a JSON
reply from a chat tool, can still produce an anonymous yes, and that would run a
destructive call under an audit trail claiming somebody had agreed to it.

An approval nobody's name is on is not a second pair of eyes. The approver's
name lands on the `success` audit event beside the caller's, the only place both
people appear, because the downstream API still sees one service account.

This is not the permission check repeated. The caller already holds
`testrail:delete`; approval is the separate question of whether _this_ call
should happen. It is also the one check here that cannot be a decision about
whether to register something, because it turns on arguments that do not exist
until the call. An unapproved capability is therefore visible in `tools/list` and
refused on invocation, unlike an unpermitted one.

**Silence is a refusal.** `approvalTimeoutMs` defaults to 45s, under the 60s
idle timeout most proxies ship with. An `onApproval` that throws refuses too,
rather than letting the action through on the strength of a Slack outage, and an
answer arriving after the deadline changes nothing: the caller has already been
told no.

A refusal reaches the handler's place as an `ApprovalRefusedError` carrying the
capability, a `refusal` code and, when there was one, the person who declined.
The audit event is
`phase: 'refused'` with `decision: 'deny'`, and its `durationMs` covers the wait,
so the log shows what a call actually cost rather than what the handler did.

**A capability that asks for a person while no sink can be reached fails at
boot**, not at the first destructive call. `server(...)` and `gate(...)` both
refuse to wire it, the same way an unreachable capability refuses to start.

Nothing here is durable, and it does not need to be. The caller is still on the
other end of an open request, so a process that dies mid-question takes the
request with it and the action correctly did not happen. Durability is only owed
once you have told a caller you are done and promised to act later, which is a
promise this never makes.

If you need approval that outlives the request, keep the same seam: have
`onApproval` write a pending row, return `{ approved: false, reason: 'ticket
appr_123' }`, and add a tool of your own that polls it. The store lives in your
application, where you can see it, and this package stays something you install
rather than something you run.

`gate()` takes the same options for tools you did not write: an `approval` map
keyed exactly like `permissions`, plus `onApproval`. Adding a person in front of
somebody else's destructive tool is the best reason to reach for it.

### `gate(server, principal, options)`

For an MCP server you already have, from another package or one you are not ready
to change, whose tools were never declared with a permission.

```ts
// one hook in their builder
const server = options.wrap ? options.wrap(new McpServer(info, opts)) : new McpServer(info, opts);

// your connector
createServer: (principal) =>
  buildServer(config, {
    wrap: (server) =>
      gate(server, principal, { permissions: { get_case: 'testrail:read', delete_run: 'testrail:delete' } }),
  }),
```

The reader never sees `delete_run` in `tools/list`, from a builder that knows
nothing about any of this. Their calls land in your `onAudit` log, which is the only
record tying a person to an action when the downstream API sees one service account.

A registration with no entry in the map throws, naming the tool. Dropping it either
way is how a tool nobody priced ends up reachable by everyone, or by nobody, with
no error to read.

This needs the hook because the SDK keeps a built server's tool list private, so
nothing can filter what it never saw. Pass the same map as `permissions` to
`createMcpFetch` and the boot-time check still covers the roles side.

### `recordCapabilities(factory)` — building that map

The map above has to name every capability the server registers, and nothing
produced it: you wrote it by hand and it drifted quietly. `mcp-authz/testing`
reads it off the server instead.

```ts
import { recordCapabilities } from 'mcp-authz/testing';

const { names, definitions } = await recordCapabilities(() => buildServer(TEST_CONFIG));

expect(names).toEqual(Object.keys(PERMISSIONS).sort());
expect(definitions).toMatchSnapshot();
```

It builds your server, connects a client over an in-memory transport, and lists
tools, prompts, resources and templates, labelled the way `gate()` labels them.
Build it **ungated**: a gated server answers per principal, so listing one hands
you a map missing exactly the capabilities that most need a price.

Write the map from `names`, `as const`, so `gate()` infers the permission union
and a typo is a compile error. A person prices each entry. Permissions are never
guessed from `readOnlyHint`: the specification says annotations are hints and
that tool-use decisions must not be made from them.

`gate()` already refuses to start on a capability with no price, which covers a
dependency that adds a tool. `definitions` covers the one it cannot see — a
capability that keeps its name while its description, input schema, prompt
arguments or URI template change underneath. Each holds the whole definition as
served (key order sorted, `_meta` and `icons` left out), so a snapshot turns that
into a diff of the exact words on the pull request. With `gate()` in your own
server, that snapshot is the check; `createMcpProxy` enforces the same record at
runtime.

### `mcp-authz/openapi` — the same bet on an HTTP API

An OpenAPI document is the other catalogue an agent reads. A tool that is never
registered is a tool the model never sees; an operation that is never in the
served document is an operation the agent never calls. Same move, same policy,
same audit events, on `operationId` instead of a tool name.

```ts
import { createOpenApiFetch, recordOperations, toPermissionsModule } from 'mcp-authz/openapi';

// The map, generated from the document rather than written by hand.
// recordOperations(spec).names → toPermissionsModule → PERMISSIONS
export default createOpenApiFetch({
  spec,
  permissions: PERMISSIONS, // { getCase: 'cases:read', deleteCase: 'cases:delete', … }
  resourceServerUrl: new URL(process.env.API_PUBLIC_URL!),
  oauthMetadata,
  policy,
  onAudit: (event) => logger.info(event),
  upstream: (request) => app.fetch(request), // your API, unchanged
});
```

Dana fetches `/openapi.json` and gets three read operations. Alice fetches the
same path and gets the write and the delete too. Dana calling `DELETE
/cases/C1234` anyway is refused with the permission she lacks — the smaller
document was a context saving, never the boundary.

**Anything the document does not describe is refused**, with a 404 that says so.
That is the same rule as `gate()`: a capability nobody priced is reachable by
everyone or by nobody, with no error to read. Routes you deliberately keep out
of the spec — a health check, static files — belong outside this wrapper rather
than behind it.

`recordOperations(spec)` needs the document and nothing else: no running server,
no introspection, and it refuses an operation with no `operationId`, because a
generated fallback name is a second naming scheme that changes under a path
rename. Boot fails on an operation the map does not price, on a map entry naming
an operation the document no longer has, and on a permission no role grants.

Audit events are the ones you already have — `mcp_authz.audit.v1` with
`kind: 'operation'`, the `operationId` as `name`, and the concrete path as
`resource` — so one query covers both surfaces of the same product.

This entry point does not import the MCP handler, its route classification or
its scope step-up: it is its own bundle, ~10 kB plus the policy and verifier
chunks it shares.

### `createMcpProxy` — URL-only upstream

When there is no builder hook, `mcp-authz/proxy` sits in front of a vendor MCP
reached only by URL. It serves from a compiled policy: your policy document,
whose `servers` section prices each capability, checked against the contract
[mcp-contract](https://www.npmjs.com/package/mcp-contract) recorded for the
upstream.

```bash
npx -y mcp-contract record contracts/cases.jsonc --url https://vendor.example.com/mcp \
  --header 'Authorization: Bearer ${UPSTREAM_TOKEN}'
```

That writes `contracts/cases.jsonc` and `contracts/cases.schema.json`, whose
`"x-mcp-contract-tools"` map holds every tool, prompt, resource and skill as served.
Price them in the policy:

```json
{
  "roles": { "reader": ["cases:read"], "editor": ["cases:read", "cases:write"] },
  "rules": [{ "id": "staff-read", "match": { "domain": "acme.com" }, "role": "reader" }],
  "servers": {
    "cases": {
      "tools": { "get_case": "cases:read", "update_case": "cases:write", "delete_case": false },
      "resources": { "case": "cases:read" }
    }
  }
}
```

```ts
import { compileOrThrow, parsePolicy } from 'mcp-authz';
import { createMcpProxy } from 'mcp-authz/proxy';
import cases from './contracts/cases.schema.json' with { type: 'json' };
import document from './policy.json' with { type: 'json' };

const compiled = await compileOrThrow({
  policy: parsePolicy(document),
  contracts: { cases },
});

export default createMcpProxy({
  resourceServerUrl: new URL(process.env.MCP_PUBLIC_URL!),
  oauthMetadata: {/* same as createMcpFetch */},
  verifier: { jwksUri: process.env.OAUTH_JWKS_URI! },
  compiled,
  server: 'cases', // which server in the policy this proxy fronts
  upstream: {
    url: process.env.UPSTREAM_URL!,
    bearer: process.env.UPSTREAM_TOKEN!, // or (who) => a key for that person's role
    timeoutMs: 30_000, // 504 past it, answer included
  },
  onAudit: (event) => auditLog.write(event), // attempt, then success | failure
});
```

`compile` (or `compileOrThrow`, which throws listing every error) checks the
two against each other. A priced capability the contract has no record of is an
error; a recorded one the policy does not name is unassigned, unreachable, and a
warning; `false` disables one on purpose. The proxy refuses anything but a
successful compile's result. A resource is priced by name, and the URI or
template a read names comes from the contract.

A price of `{ "permission": "cases:admin", "approval": "always" }` asks
`onApproval` (the same `ApprovalSink` as embed mode, bounded by
`approvalTimeoutMs`, default 45000) before each call is forwarded. A refusal is
JSON-RPC `-32003` to the client, with `error.data.reason` telling a person's no
(`approval_refused`) from silence (`approval_timeout`) and a broken approver
(`approval_unavailable`), and an audit event with `decision: 'deny'`,
`phase: 'refused'`. A policy that asks for approval with no `onApproval` refuses
to boot. Every audit event carries `bundle`, the compiled policy's digest.
`"approval": { "when": [{ "argument": "amount", "above": 20 }] }` asks only for
calls whose arguments meet a condition (`above`, `below`, `equals`, `in`).

In CI, `mcp-contract check contracts/cases.jsonc` exits 1 when the upstream
drifts or its instructions change. Each difference is marked `dangerous` (more
can reach the server or the model), `breaking` or `additive`, and
`--fail-on dangerous` fails CI only on the first; the proxy hides every changed
capability either way. `mcp-contract approve` re-records.

The proxy speaks MCP 2026-07-28 only: anything but a POST is a 405, and a
request without validated `Mcp-Method` and `Mcp-Name` routing headers is a 400.
Clients that still open with the 2025 `initialize` handshake cannot use it.

An upstream can keep a name you approved and rewrite the description to
steer the model, or add an argument to carry data out. So a capability whose
definition differs from the record is left out of listings, with a
`console.warn` naming it and the changed fields. A call to a capability not
checked in the last 60 seconds makes the proxy list the upstream itself first;
one that changed or is no longer listed is refused with a 403. The upstream's
instructions are held to the recorded `server:instructions` and removed when
they differ. Re-recording is how a change is approved. This catches a change in
what the model is told; it does not prove a remote tool behaves as it did, or
that its output is free of prompt injection.

The proxy is stricter than embed mode, because nothing downstream of it re-checks
anything and it forwards on a service credential that outranks the caller.
Methods are on an explicit list: listings, `server/discover`, `ping` and two
notifications pass; calls, prompt gets and reads are priced; a
`completion/complete` is priced as the prompt or resource it completes, and a
`subscriptions/listen` as a read of each URI it names, scopes included; anything else is a 400
with `-32601`. Routing headers that disagree with the body, and a body that
repeats a JSON key, are refused rather than forwarded. A read must satisfy every
priced resource covering its URI. A capability the policy does not price is refused
outright. Filtered listings are marked private and `no-store`.
A `tools/call` whose arguments break the recorded `inputSchema` is a 400.
Answers are screened: `structuredContent` that breaks the recorded
`outputSchema` is withheld, and output carrying invisible characters or text
addressed to the model arrives after a notice to treat it as data. That notice
is not a guarantee, and nothing verifies what a remote tool actually does; keep
the service credential to least privilege. The caller's
`Authorization` and `Cookie` stay at the edge.

`upstream.timeoutMs` caps one forwarded request, and the proxy passes the
incoming request's `signal` on, so a client that disconnects stops the upstream
request too. The proxy never retries. `onAudit` receives the
`mcp_authz.audit.v1` events embed mode emits, for each forwarded `tools/call`,
`prompts/get` and `resources/read`. When the `attempt` write throws, the call
does not run and the caller gets a `503`.

Skills, tasks and calls that ask for input pass through too. A policy prices a
skill by name under `skills`, and that price covers every file in its folder;
each file read is held to the digest `mcp-contract record` wrote. A task
answers only to the person who started it. When a tool call answers
`input_required` or `upload_required`, the client holds the upstream's
`requestState` sealed to the caller and the call, and a priced approval is asked
for each round, with the answers it brings. Pass `requestStateKey` and a shared
`tasks` store when more than one instance serves the proxy.

See [proxy mode](https://jagreehal.github.io/mcp-authz/typescript/proxy/) and the
[`proxy-example`](../../apps/proxy-example) app.

### Boot-time reconciliation

Pass both `policy` and a server built by `authz`, and startup compares them:

```
MCP policy validation failed

Unreachable capability:
  delete_case
    requires: cases:delete
    granted by: no role
```

An unreachable capability throws, because it is dead code that looks live. A permission no capability
requires only warns, because granting a role ahead of the tool that will use it is
how a staged rollout works.

### External entitlements and rich context

Use `authorize` instead of `policy` when permissions live in an IdP, database
or policy service. `definePermissions` preserves compile-time names without
inventing a static policy, and `createPrincipal` builds the decision safely.

```ts
import { authz, createPrincipal, definePermissions, type Principal } from 'mcp-authz';

const permissions = definePermissions(['cases:read', 'cases:write'] as const);
type Permission = (typeof permissions.permissions)[number];
type Context = { principal: Principal<Permission>; tenant: Tenant };

const { tool, server } = authz(permissions, {
  principal: (context: Context) => context.principal,
});

const createServer = server(
  [tool('whoami', { permission: 'cases:read' }, async (_args, context) => describeTenant(context.tenant))],
  { name: 'acme', version: '1.0.0' },
);

const fetch = createMcpFetch({
  // ...resourceServerUrl, oauthMetadata, verifier
  authorize: async (identity) => {
    const grants = await entitlementsFor(identity.issuer, identity.sub);
    return createPrincipal(identity, grants.roles, grants.permissions);
  },
  resolve: async (_identity, principal) => ({
    principal,
    tenant: await tenantFor(principal.issuer, principal.sub),
  }),
  createServer,
});
```

With a static `policy`, `resolve` still enriches its decision without widening
it. In either mode the complete context reaches handlers directly; definitions
stay at module scope and boot-time reconciliation remains available for static
policies.

Pass `permissions` only when your own wrapper hides the map attached to a built
server factory.

### Refusing a caller

```ts
throw AccessDeniedError.notPermitted(email);
throw AccessDeniedError.noCredential(email, 'a TestRail API key');
```

The gate turns either one into HTTP `403` with
`{"error":"forbidden","reason":"policy_denied"}` and the message as
`error_description`. It deliberately carries no Bearer challenge: a token upgrade
cannot repair company policy.
`error.reason` is `'not_permitted'` or `'no_credential'` for your logs. A caller
who matches no rule gets the first of these before your `resolve` runs.

Throw it from `resolve`, never from `createServer`. The SDK owns factory failures,
so a refusal raised in there reaches the caller as a 500 with the reason stripped.

### Scope step-up (SEP-2243)

```ts
toolScopes: {
  search_docs: 'mcp',
  update_doc: ['mcp', 'write'],
},
```

Use `capabilityScopes` when prompts or resources need step-up too. Keys are a
bare tool name (or `tool:name`), `prompt:name`, and `resource:<uri>`.
`createServer` route metadata lets startup reject keys that name no registered
capability. Startup also rejects duplicate bare/`tool:` aliases. Each scope
must contain one RFC 6749 scope token. Empty lists and space-delimited values
fail during construction.

Scopes and permissions are deliberately separate axes. A scope gap is a 403 the
client can fix by re-authorising; a permission gap is an administrator's job.

Permissions determine capability visibility. Scopes determine whether this token
can invoke a visible capability. The request order is therefore: verify the baseline
token, evaluate capability permission, challenge for missing capability scope, then
dispatch. An unpermitted caller is never prompted through a futile step-up.

```text
cases:write permission ✓  +  write scope ✗
    tools/list            → update_case is visible
    tools/call            → 403 insufficient_scope, scope="mcp write"
    client re-authorises  → retry
```

Insufficient scope becomes HTTP `403` with `WWW-Authenticate: … error="insufficient_scope"`, which a conforming client can act on. A tool `isError` cannot.

The map is also used to advertise every supported scope in protected-resource
metadata. Scope selection happens only after the 2026 request classifier and
standard-header validation have proved `Mcp-Method` and the decoded `Mcp-Name`
match the JSON-RPC body. Missing, malformed or dishonest routing headers are
HTTP 400 and never reach a tool. SEP-2243 Base64 sentinel names are decoded
before lookup, so encoding a name cannot downgrade its scope.

Choosing a scope means reading the body, because the capability is named in it
and not trustworthily in a header. That read happens **after** the bearer gate,
not before: the per-capability scope is checked against the token this request
already carries, so nobody who cannot present a valid one gets to make this
process parse anything. Only a POST is read, only up to `maxRequestBytes` (1 MiB
by default, over it a 413), and only when its content type is JSON (415
otherwise). A GET carries no body to check its headers against, so it is held to
the baseline rather than to whatever its headers claim.

### `policy.explain(identity)` and the CLI

The decision tells you what Alice may do. It cannot tell you why, and why is
what gets asked when somebody is surprised.

```ts
const { principal, matched, deniedBy } = policy.explain(identity);
```

`matched` carries every rule that fired, each with its index in your `rules`
array, so the answer points at the line an administrator edits. `deniedBy` is
set when a deny emptied the grant. Nothing on the request path calls this, so
it costs a served request nothing.

The same questions from a terminal, with no server running. The CLI compiles
the policy document against `<server>.schema.json` for each server it prices,
read from `./contracts` beside the policy unless `--contracts` says otherwise:

```bash
npx mcp-authz check policy.json [--contracts <dir>] [--json]
npx mcp-authz explain policy.json --identity alice.json   # or - for stdin
npx mcp-authz explain policy.json --role reader
```

```text
alice@acme.com

Matched rules
  staff-read  issuer=https://auth.acme.com and domain=acme.com -> reader
  alice-edits  issuer=https://auth.acme.com and email=alice@acme.com -> editor

Effective roles
  reader
  editor

Permissions
  cases:read
  cases:write

Capabilities
  cases  get_case        allow
  cases  search_cases    allow
  cases  update_case     allow
```

`check` prints the role, permission, server and capability counts, the bundle
digest, a "Who reaches what" table (role, server, label, permission, and
`needs approval` where the price asks for one), what each role's tools cost in
the model's context, then errors, warnings and notes. It exits 1 on any error,
the same compile the proxy runs at boot, so a mistake fails the pull request
rather than the deploy. An unused permission stays a warning, because granting
a role ahead of the tool that will use it is how a staged rollout works.
`--json` prints `{ ok, provenance, matrix, tokens, diagnostics }`.

`explain --identity` lists the rules that matched, by id, the deny rule if one
emptied the grant, the effective roles and permissions, and each capability's
decision (`allow`, `require-approval`, or `deny` with a reason).
`--identity` takes an `Identity` or a decoded token payload (`iss`, `sub`,
`email`, `email_verified`, `hd`), or `-` to read one from stdin. It answers a
what-if, so it trusts the file it is handed rather than verifying a signature.
`explain --role` lists the role's permissions, the capabilities they reach, and
the rules that give it.

`<policy>` is `.json`/`.jsonc`, or a `.ts`/`.js` module whose default export is
the document or a `definePolicy()` result.

### Stdio servers

Pinning a stdio server's tools, checking them for drift and hiding the ones
you leave out is [mcp-contract](https://www.npmjs.com/package/mcp-contract), a
separate package: `npx -y mcp-contract record cases.jsonc -- npx -y @acme/cases-mcp`.
See [Pin a server's tools](https://jagreehal.github.io/mcp-authz/wrap/).

### `mcp-authz/policy`

The policy half on its own (`definePolicy`, `parsePolicy`, `definePermissions`,
`createPrincipal`, `Principal`, `Identity`, `reconcile`) with no MCP code in
the module graph:

```ts
import { definePolicy, type Identity } from 'mcp-authz/policy';
```

The decision is `identity → principal → permissions`; MCP is one surface that
consumes it. Gating an Agent SDK tool loop or a plain HTTP tool API reuses the
same policy object and the same file an administrator edits.

Note this shrinks what you _load_, not what you _install_: `@modelcontextprotocol/server`
is still a dependency of the package. Splitting it out only becomes worth doing
if a non-MCP consumer actually turns up.

### Node listen helper

```ts
import { listenMcp } from 'mcp-authz/node';

await listenMcp(fetch, { port: 8200, name: 'acme-mcp', info: { resource: url } });
```

Binds every interface; the bearer gate is the security boundary.

## See it work, without an authorization server

```bash
git clone https://github.com/jagreehal/mcp-authz && cd mcp-authz && pnpm install
pnpm --filter mcp-authz-node-example dev                 # :8200, local dev key
pnpm --filter mcp-authz-node-example token dana@acme.com # reader
pnpm --filter mcp-authz-node-example token alice@acme.com # editor
```

Paste a token into the MCP Inspector. Dana sees `whoami` and `get_case`, Alice
also sees `update_case`, and `sam@other.com` gets HTTP 403 before any tool runs.
The full walkthrough, including scope step-up and an IdP group claim, is in
[apps/node-example](https://github.com/jagreehal/mcp-authz/tree/main/apps/node-example).

## Configuration (typical deployment)

| Variable                       | Purpose                                         |
| ------------------------------ | ----------------------------------------------- |
| `MCP_PUBLIC_URL`               | URL Claude reaches                              |
| `OAUTH_ISSUER`                 | Authorization server issuer                     |
| `OAUTH_AUTHORIZATION_ENDPOINT` | From AS metadata                                |
| `OAUTH_TOKEN_ENDPOINT`         | Same                                            |
| `OAUTH_REGISTRATION_ENDPOINT`  | Optional; needed if clients still use DCR       |
| `OAUTH_JWKS_URI`               | Signing keys                                    |
| `GOOGLE_WORKSPACE_DOMAIN`      | Optional. Refuse tokens outside your domain     |
| `MCP_POLICY`                   | Optional. Policy JSON, when not written in code |

Every value except the last two comes off your authorization server. Pass
`OAUTH_ISSUER` alone to `discoverOAuth` and it reads the endpoints and
`jwks_uri` for you. See [Point your authorization server at it](#point-your-authorization-server-at-it)
for what to configure there first.

## Spec (2026-07-28)

- Strict 2026 Streamable HTTP via SDK `createMcpHandler`; opt in to legacy explicitly
- Standard routing headers are validated against the body before scope selection
- RFC 9728 Protected Resource Metadata
- RFC 8707 resource indicators / audience binding
- Prefer AS support for **CIMD**; DCR is deprecated in this protocol revision

CI covers Node 24 and 26.

## License

MIT
