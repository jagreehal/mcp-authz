---
name: mcp-authz-authz
description: Gates the MCP tools, prompts and resources you write by each caller's permissions, using a typed policy.ts, authz() and createMcpFetch. Use when building a TypeScript MCP server that should list and run each capability only for callers whose role grants it.
---

# mcp-authz: `authz()` for capabilities you write

## 1. Write the policy as TypeScript

```ts
// policy.ts
import { definePolicy } from 'mcp-authz';

export default definePolicy({
  version: 1,
  roles: {
    reader: ['cases:read'],
    lead: ['cases:read', 'cases:write'],
  },
  rules: [
    // Everyone with a verified acme.com address reads.
    { id: 'staff', match: { issuer: 'https://auth.acme.com', domain: 'acme.com' }, role: 'reader' },
    { id: 'alice', match: { issuer: 'https://auth.acme.com', email: 'alice@acme.com' }, role: 'lead' },
  ],
});
```

`definePolicy` infers the permission names from the roles, so `tool()` accepts
only `'cases:read' | 'cases:write'` and a misspelt permission fails to compile.
Your editor completes role and permission names, and the file takes comments.
Import it with the extension your module resolution expects (`./policy.js` under
`NodeNext`). The CLI loads `policy.ts` with Node's built-in TypeScript support,
so keep it to the policy object and imports that name their file extension.

How rules decide:

- `match` takes `issuer`, `sub`, `client`, `email`, `domain` and `claim`
  (`{ 'path.to.claim': 'value' }`). Every field given must hold. `email` and
  `domain` match only a verified address.
- The roles of every matching rule add up. One matching `deny: true` rule takes
  them all away.
- A caller who matches no rule holds nothing and is refused.
- Give each rule an `id`: explanations, audit and `diff` name rules by it.

## 2. Declare the capabilities

```ts
import { authz, createMcpFetch } from 'mcp-authz';
import { z } from 'zod';
import policy from './policy.js';

const { tool, prompt, resource, server } = authz(policy);

const createServer = server(
  [
    tool('search_cases', { permission: 'cases:read' }, async () => ({ content: [] })),
    tool(
      'update_case',
      { permission: 'cases:write', inputSchema: { id: z.string() }, audit: ({ id }) => `case:${id}` },
      async ({ id }) => ({ content: [{ type: 'text', text: `updated ${id}` }] }),
    ),
  ],
  { name: 'case-tracker', version: '1.0.0' },
);
```

`server()` registers, per request, only what the caller's permissions reach. A
reader's `tools/list` leaves out `update_case`, and a call naming it anyway gets
`403 policy_denied`.

Labels are the same everywhere (permission maps, scope maps, contracts):

| Kind     | Label            |
| -------- | ---------------- |
| tool     | `search_cases`   |
| prompt   | `prompt:triage`  |
| resource | `resource:cases` |

## 3. Serve it

```ts
import { listenMcp } from 'mcp-authz/node';

const handler = createMcpFetch({
  resourceServerUrl: new URL('https://mcp.acme.com/mcp'),
  oauthMetadata: {
    issuer: 'https://auth.acme.com',
    authorization_endpoint: 'https://auth.acme.com/authorize',
    token_endpoint: 'https://auth.acme.com/token',
    response_types_supported: ['code'],
  },
  verifier: { jwksUri: 'https://auth.acme.com/.well-known/jwks.json' },
  policy,
  createServer,
  legacy: 'stateless',
});

await listenMcp(handler, { port: 8000 });
```

`createMcpFetch` returns a `fetch` handler: export it from a Worker, or bind it
on Node with `listenMcp` (needs `@modelcontextprotocol/node` installed).
`discoverOAuth('https://auth.acme.com')` fetches `oauthMetadata` for you.

## Policy as data

When the policy is a JSON file, an environment variable or a database row, load
it with `parsePolicy`:

```ts
import { parsePolicy } from 'mcp-authz';

const policy = parsePolicy(JSON.parse(process.env.MCP_POLICY!), ['cases:read', 'cases:write']);
```

- `parsePolicy(document)` runs every check `definePolicy` runs and returns
  `Policy` (permissions typed as `string`).
- `parsePolicy(document, ['cases:read', 'cases:write'])` returns
  `Policy<'cases:read' | 'cases:write'>`. It throws when a role or price names
  any other permission, or when the document's own `permissions` list differs.
- `definePolicy(document)` on an imported JSON document does not compile:
  TypeScript widens the JSON's strings (`role: 'reader'` becomes `string`).
  Use `parsePolicy`.

## Approval and audit

```ts
tool(
  'refund',
  {
    permission: 'billing:write',
    inputSchema: { orderId: z.string(), amount: z.number() },
    audit: ({ orderId }) => `order:${orderId}`,
    approval: ({ amount }) => amount > 500,
  },
  async ({ orderId }) => ({ content: [] }),
);
```

`audit` names what the call touched. `approval` is `true` or a predicate on the
arguments; it asks a second person after the permission check passed. Pass
`onApproval` to `server()` (it receives `{ issuer, sub, email, kind, name,
permission, arguments, inputResponses?, resource, at }` and returns
`{ approved: true, by }` or `{ approved: false, by?, reason? }`). Silence past
`approvalTimeoutMs` (default 45000) is a refusal. A refusal throws
`ApprovalRefusedError`, whose `refusal` is `approval_refused`,
`approval_timeout` or `approval_unavailable`. Wire `onAudit` as in the
mcp-authz-audit skill.

## Callers without a person

A static key: verify it yourself with `tokenVerifier` and name the agent in
`identityFromAuth`. `sameKey` stands for your constant-time comparison.

```ts
import { OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';

createMcpFetch({
  resourceServerUrl,
  oauthMetadata, // required by the type, never followed
  tokenVerifier: {
    async verifyAccessToken(token) {
      if (!sameKey(token)) throw new OAuthError(OAuthErrorCode.InvalidToken, 'Invalid bearer token');
      return { token, clientId: 'agent', scopes: ['mcp'], expiresAt: Math.floor(Date.now() / 1000) + 3600 };
    },
  },
  identityFromAuth: () => ({
    issuer: resourceServerUrl.origin,
    sub: 'agent',
    emailVerified: false,
    claims: {},
  }),
  policy, // rules: [{ id: 'agent', match: { sub: 'agent' }, role: 'reader' }]
  createServer,
  legacy: 'stateless',
});
```

A client-credentials token from your authorization server carries a `sub` and
no email: keep the built-in verifier with `verifier: { requireEmail: false }`
and match the agent's `sub`. Email and domain rules never match it.

## Failures and fixes

| You see                                                               | Cause                                                                  | Fix                                               |
| --------------------------------------------------------------------- | ---------------------------------------------------------------------- | ------------------------------------------------- |
| Every client refused with a message about `initialize`                | `legacy` defaults to `'reject'`; clients still send the 2025 handshake | Set `legacy: 'stateless'`                         |
| Boot throws `MCP policy validation failed ... Unreachable capability` | A capability's permission is granted by no role                        | Grant it to a role, or remove the capability      |
| Boot warns `MCP policy has unused permissions`                        | A role grants a permission no capability requires                      | Fine during a staged rollout; otherwise remove it |
| Boot throws `MCP approval is not configured`                          | A capability has `approval` and `server()` has no `onApproval`         | Pass `onApproval`, or drop `approval`             |
| Type error on `permission`                                            | The name is not in the policy's roles                                  | Fix the spelling, or grant it in `policy.ts`      |
| Type error passing JSON to `definePolicy`                             | Imported JSON has widened strings                                      | Use `parsePolicy`                                 |

Two different 403s reach callers. `policy_denied` means an administrator must
change the policy; signing in again does not help. `insufficient_scope` carries
a `WWW-Authenticate` challenge and the client can step up. A hidden capability
saves context; the permission check on each call is the boundary.

Related skills: mcp-authz-gate (servers you did not write), mcp-authz-audit,
mcp-authz-permission-map.
