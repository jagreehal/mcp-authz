---
name: mcp-authz-otel
description: Writes mcp-authz audit, access-decision and security events onto OpenTelemetry spans with the sinks from mcp-authz/otel, with hashed identifiers and tail-sampling keep, on Node or Cloudflare Workers. Use when an MCP server or proxy built with mcp-authz should show who called what, and what the policy decided, in its traces.
---

# mcp-authz: audit events on your traces

`mcp-authz/otel` depends on `@opentelemetry/api` alone. You initialise the SDK
(the examples use `autotel`); the sinks write onto the active span.

## Node

```ts
import { init } from 'autotel';
import { authz, createMcpFetch } from 'mcp-authz';
import { createOtelAuthzSinks } from 'mcp-authz/otel';
import policy from './policy.js';

init({ service: 'cases-mcp', endpoint: process.env.OTEL_EXPORTER_OTLP_ENDPOINT });

const { onAudit, onDecision } = createOtelAuthzSinks({ hashKey: process.env.AUDIT_HASH_KEY });

const { server } = authz(policy);
const createServer = server(definitions, { name: 'cases', version: '1.0.0', emitter: 'cases-prod', onAudit });

export default createMcpFetch({
  // ...
  policy,
  createServer,
  emitter: 'cases-prod',
  onDecision,
});
```

Call `init` once per process, at module level. `createServer` runs per request.

## Proxy

```ts
import { createOtelAuthzSinks, createTracedFetch } from 'mcp-authz/otel';

const { onAudit, onDecision, onSecurityEvent } = createOtelAuthzSinks({ hashKey: env.AUDIT_HASH_KEY });

createMcpProxy({
  // ...
  onAudit,
  onDecision,
  onSecurityEvent,
  upstream: { url, bearer, fetch: createTracedFetch() }, // the upstream joins the trace
});
```

`onSecurityEvent` records each time the proxy hides a changed definition or
instructions, or withholds or flags an answer, as span events with the recorded
and live definition hashes. Raw definitions and answer text stay off the span.

## Workers

Initialise with `autotel-cloudflare`, keep Node's `autotel` out of the Worker,
and enable `nodejs_compat` in `wrangler.toml`.

```ts
import { wrapModule } from 'autotel-cloudflare';

let proxy: Promise<(request: Request) => Promise<Response>> | undefined;

export default wrapModule(
  { service: { name: 'mcp-proxy' }, nativeTracing: 'auto' },
  {
    async fetch(request: Request, env: Env) {
      proxy ??= proxyFromEnv(env);
      return (await proxy)(request);
    },
  },
);
```

## Options

| Option          | Default | Effect                                                                                                     |
| --------------- | ------- | ---------------------------------------------------------------------------------------------------------- |
| `hashKey`       | none    | HMAC-SHA-256 of `sub`, `email` and `approvedBy`. Without it those fields stay off the span                 |
| `forceKeep`     | `true`  | Sets `autotel.sampling.tail.keep` so authz spans survive tail sampling                                     |
| `captureErrors` | `false` | Copies the first 500 characters of a handler's error message; `security.outcome` marks failures either way |

Read `hashKey` from a secret (`wrangler secret put AUDIT_HASH_KEY` on Workers).
A key in source lets anyone with the repository match digests to people.

The single sinks are `createOtelAuditSink` and `createOtelDecisionSink`;
`createIdentifierHasher(hashKey)` gives you the same digest for your own
fields. Wire `onDecision` as well as `onAudit`: refusals reach `onDecision`
alone.

Related skills: mcp-authz-audit (the events), mcp-authz-proxy, mcp-contract
(`wrap` emits the same security events when `OTEL_EXPORTER_OTLP_ENDPOINT` is
set and `autotel` is installed).
