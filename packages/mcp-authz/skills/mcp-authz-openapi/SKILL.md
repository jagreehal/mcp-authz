---
name: mcp-authz-openapi
description: Gates an HTTP API by operationId with createOpenApiFetch from mcp-authz/openapi, using the same typed policy and audit events as the MCP side, and serves each caller an OpenAPI document filtered to what they may call. Use when an agent calls a REST API described by an OpenAPI document and each caller should reach only some operations.
---

# mcp-authz: gating an HTTP API by `operationId`

## 1. Scaffold the permission map from the document

```ts
import { writeFileSync } from 'node:fs';
import { recordOperations, toPermissionsModule } from 'mcp-authz/openapi';

writeFileSync('permissions.ts', toPermissionsModule(recordOperations(spec)));
```

`recordOperations` reads the document only; no server runs. Every operation
starts priced `'TODO:unassigned'` (`UNASSIGNED`), which no role grants, so the
API refuses to start until you replace each one with a real permission.

## 2. Write the policy

```ts
// policy.ts
import { definePolicy } from 'mcp-authz';

export default definePolicy({
  version: 1,
  roles: { reader: ['cases:read'], admin: ['cases:read', 'cases:delete'] },
  rules: [
    { id: 'staff', match: { issuer: 'https://auth.acme.com', domain: 'acme.com' }, role: 'reader' },
    { id: 'ops', match: { issuer: 'https://auth.acme.com', claim: { groups: 'ops' } }, role: 'admin' },
  ],
});
```

A policy that arrives as data goes through `parsePolicy(document, permissions?)`
from `mcp-authz`.

## 3. Wrap the API

```ts
import { createOpenApiFetch } from 'mcp-authz/openapi';
import policy from './policy.js';

export default createOpenApiFetch({
  spec,
  permissions: { getCase: 'cases:read', deleteCase: 'cases:delete' },
  resourceServerUrl: new URL('https://api.acme.com'),
  oauthMetadata,
  policy,
  emitter: 'cases-api',
  onAudit: (event) => logger.info(event),
  onDecision: (event) => logger.warn(event),
  upstream: (request) => app.fetch(request), // your API, unchanged
});
```

Defaults: `requiredScopes` is `['api']`; the filtered document is served at
`/openapi.json` (`specPath` moves it). Pass `policy` or `authorize`, not
both. `mcp-authz/openapi` does not load the MCP handler.

## What it does

- **Per-caller document.** `/openapi.json` is authenticated and lists only the
  caller's operations; empty path items are dropped and `components` is kept
  whole.
- **Per-request check.** Calling a hidden operation is refused with the
  permission the caller lacks. The check on the request is the boundary; the
  smaller document saves context.
- **Undescribed routes refused.** A route with no operation is a 404. Mount
  health checks and static files outside this wrapper.
- **Audit by status.** `kind: 'operation'`, `attempt`, then `success` or
  `failure`; a 4xx or 5xx is a failure with `error: 'HTTP 409'` and the like.

## Failures and fixes

| You see                                                                         | Cause                                                                             | Fix                                    |
| ------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- | -------------------------------------- |
| `GET /cases/{id} has no operationId, and the permission map is keyed by it.`    | An operation without `operationId`                                                | Add one in the document                |
| `operationId 'x' is used by both ...`                                           | Duplicate `operationId`                                                           | Make them unique                       |
| `The permission map prices 'x', which the document describes no operation for.` | A renamed or removed `operationId`                                                | Rename or remove the key               |
| `The permission map puts no price on 'x'.`                                      | An operation missing from the map                                                 | Add it with a permission               |
| `MCP policy validation failed ... Unreachable capability`                       | A price no role grants, such as a leftover `TODO:unassigned`                      | Replace it with a granted permission   |
| 404 naming the path it answers on                                               | Request outside `resourceServerUrl`, which is both mount point and token audience | Mount and mint tokens for the same URL |

Related skills: mcp-authz-audit, mcp-authz-permission-map.
