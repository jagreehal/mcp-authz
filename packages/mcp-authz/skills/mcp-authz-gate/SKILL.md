---
name: mcp-authz-gate
description: Adds per-caller permissions, audit and human approval to an MCP server you did not write, by wrapping it with gate() before it registers its capabilities. Use when the server comes from another package or code you cannot change, and its builder can take a wrap hook.
---

# mcp-authz: `gate()` for servers you did not write

`gate()` wraps an `McpServer` before the builder registers anything, and
prices each registration from a flat label-to-permission map. It cannot read a
server that is already built: the SDK keeps the registered list private.

## 1. Write the policy

```ts
// policy.ts
import { definePolicy } from 'mcp-authz';

export default definePolicy({
  version: 1,
  roles: { reader: ['cases:read'], lead: ['cases:read', 'cases:write'] },
  rules: [
    { id: 'staff', match: { issuer: 'https://auth.acme.com', domain: 'acme.com' }, role: 'reader' },
    { id: 'alice', match: { issuer: 'https://auth.acme.com', email: 'alice@acme.com' }, role: 'lead' },
  ],
});
```

A policy that arrives as data goes through `parsePolicy` (see the
mcp-authz-authz skill).

## 2. Price every capability

```ts
// permissions.ts
export const PERMISSIONS = {
  search_cases: 'cases:read',
  update_case: 'cases:write',
  'prompt:triage': 'cases:read',
  'resource:cases': 'cases:read',
} as const;
```

Tools are bare names; prompts and resources carry `prompt:` and `resource:`.
Write the map `as const` so `gate()` checks each value against the policy's
permissions. Generate and test the map with `recordCapabilities` (see the
mcp-authz-permission-map skill).

## 3. Wrap before registration

The builder needs a hook. Add it, or ask the package's author for one:

```ts
// in the builder
export function buildServer(config: Config, options: { wrap?: (s: McpServer) => McpServer } = {}) {
  const base = new McpServer(info, opts);
  const server = options.wrap ? options.wrap(base) : base;
  server.registerTool('search_cases', { description: 'Find cases' }, handler);
  return server;
}
```

```ts
// your entry point
import { createMcpFetch, gate } from 'mcp-authz';
import policy from './policy.js';
import { PERMISSIONS } from './permissions.js';

export default createMcpFetch({
  resourceServerUrl,
  oauthMetadata,
  policy,
  legacy: 'stateless',
  createServer: (principal) =>
    buildServer(config, { wrap: (s) => gate(s, principal, { permissions: PERMISSIONS }) }),
});
```

An unpermitted capability is registered and then disabled, so the builder still
gets the handle it expects, and the SDK leaves it out of listings and refuses
calls to it.

## Audit and approval on their tools

```ts
gate(server, principal, {
  permissions: PERMISSIONS,
  audit: { update_case: ({ id }) => `case:${id}` },
  approval: { update_case: true },
  onApproval: async (request) => askOnSlack(request),
  approvalTimeoutMs: 45_000, // the default
  onAudit: (event) => log.info(event),
  emitter: 'cases-prod',
});
```

`audit` and `approval` take the same labels as `permissions`. `approval` takes
`true` or a predicate on the arguments.

## Failures and fixes

| You see                                                                                                               | Cause                                                                                   | Fix                                                                   |
| --------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| `gate(): no permission declared for tool 'close_run'. Add 'close_run' to the permission map, or stop registering it.` | The server registers something the map does not price, often after a dependency upgrade | Add the label with a permission; re-run the `recordCapabilities` test |
| Every capability visible to everyone, or gating has no effect                                                         | `gate()` ran on a built server                                                          | Call it inside the `wrap` hook                                        |
| A tool never gated                                                                                                    | The map keys it as `tool:search_cases`                                                  | Use the bare name                                                     |
| `gate(): tool 'update_case' asks for approval, but no 'onApproval' was passed.`                                       | `approval` names a label and `onApproval` is missing                                    | Pass `onApproval`                                                     |

When the builder offers no hook and you cannot add one, put `createMcpProxy` in
front of the server instead (see the mcp-authz-proxy skill).
