---
name: mcp-authz-audit
description: Wires the mcp_authz.audit.v1 and mcp_authz.decision.v1 events from authz(), gate(), createMcpFetch, createMcpProxy and createOpenApiFetch to a log store. Use when recording who called what, who was refused, and who approved it.
---

# mcp-authz: audit and decision events

The upstream API sees one service account. These events are where the person
appears. Wire both hooks.

| Hook         | Event                   | Emitted by                                                           | Records                                                                |
| ------------ | ----------------------- | -------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| `onAudit`    | `mcp_authz.audit.v1`    | `server()` options, `gate()`, `createMcpProxy`, `createOpenApiFetch` | Each permitted call: `attempt`, then `success`, `failure` or `refused` |
| `onDecision` | `mcp_authz.decision.v1` | `createMcpFetch`, `createMcpProxy`, `createOpenApiFetch`             | Who was let in or turned away, with their roles and permissions        |

## Setup

```ts
const createServer = server(definitions, {
  name: 'cases',
  version: '1.0.0',
  emitter: 'cases-prod',
  onAudit: (event) => logger.info(event),
  onAuditError: ({ event, error }) => retryQueue.add(event),
});

export default createMcpFetch({
  // ...
  policy,
  createServer,
  emitter: 'cases-prod',
  onDecision: (event) => logger.warn(event),
});
```

Set the same `emitter` in every entry point of one deployment.

## Fields

- `callId`: shared by the `attempt` and the terminal event of one call. Join on
  it; identity plus timestamp breaks under concurrency.
- `issuer`, `sub`, `email`: from the verified token.
- `domain`: the verified Workspace domain (`hd`), when the authorization
  server passes it through. Key an organisation by `(issuer, domain)`.
- `client`: the OAuth client the caller came through, only when the verifier
  has `trustClientId`. `actor`: the token's `act.sub` (RFC 8693), the agent
  acting for `sub`. Both are left out when the token proves neither.
- `kind`: `tool`, `prompt`, `resource`, or `operation` for
  `createOpenApiFetch`.
- `resource`: what the capability's `audit` callback returned, such as
  `case:C1234`.
- `approvedBy`: who approved, on the outcome event of a call that asked a
  person, or who said no on `refused`.
- `bundle`: the compiled policy's `bundleDigest` (proxy only).
- `error`: on `failure`. The proxy uses it for a non-2xx answer, the deadline,
  a client that hung up, or a network error. The OpenAPI entry writes
  `HTTP 409` and the like for 4xx and 5xx.

## Delivery rules

- The `attempt` write is awaited. If it throws, the call does not run (the
  proxy answers 503).
- Terminal writes happen after the action. Their failures go to
  `onAuditError({ event, error })` and cannot change the result.
- `onDecision` is awaited; a rejection fails closed.

## Mistakes to avoid

- **A third-party webhook in `onAudit`.** Their latency lands on every call
  and their outage blocks every call. Write locally, ship asynchronously.
- **Only `onAudit`.** Refusals, including a probe for a capability the caller
  was never shown, reach `onDecision` alone.
- **Raw arguments in the event.** Return a chosen identifier from `audit`, such as
  `case:C1234`, and keep what callers typed out of the log.
- **Renaming keys in a sink.** Stored queries read these keys. Add fields;
  keep existing names and meanings.

Related skills: mcp-authz-otel (the same events on spans), mcp-authz-proxy,
mcp-authz-openapi.
