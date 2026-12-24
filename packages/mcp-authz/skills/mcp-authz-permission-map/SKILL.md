---
name: mcp-authz-permission-map
description: Prices every capability an MCP server offers, from a recorded list instead of a hand-typed one, and checks the prices with the mcp-authz CLI. Use when writing the flat map gate() takes, pricing an upstream's tools in the servers section of policy.ts for createMcpProxy, or catching an upstream that changed.
---

# mcp-authz: record, price, check

Read the capability list off the server, price each entry, and let the compiler
tell you what is missing.

- **A server you build, behind `gate()`**: a flat `label -> permission` map,
  tested against `recordCapabilities`.
- **An upstream behind `createMcpProxy`**: the `servers` section of the
  policy, compiled against the contract `mcp-contract record` wrote.

## A server you build

```ts
import { recordCapabilities } from 'mcp-authz/testing';
import { expect, it } from 'vitest';
import { PERMISSIONS } from './permissions.js';

it('prices every capability', async () => {
  const { names, definitions } = await recordCapabilities(() => buildServer(TEST_CONFIG));

  expect(names).toEqual(Object.keys(PERMISSIONS).sort());
  expect(definitions).toMatchSnapshot();
});
```

```ts
// permissions.ts
export const PERMISSIONS = {
  get_case: 'cases:read',
  'prompt:triage': 'cases:read',
  'resource:case': 'cases:read',
} as const;
```

Build the server **ungated** in the test: a gated server lists only what one
principal may reach. Labels are the bare tool name, `prompt:<name>` and
`resource:<name>` (templates included). The snapshot of `definitions` turns a
changed description or schema into a reviewable diff.

## An upstream you reach by URL

```bash
npx -y mcp-contract record contracts/cases.jsonc \
  --url https://vendor.example/mcp --header 'Authorization: Bearer ${TOKEN}'
```

`record` creates `contracts/` if needed and writes `cases.jsonc` and
`cases.schema.json`. The schema file's `x-mcp-contract-tools` holds every tool,
prompt, resource, template and skill by label (`skill:<name>`, with the digest
of each file). Price them in the policy:

```ts
// policy.ts
import { definePolicy } from 'mcp-authz';

export default definePolicy({
  version: 1,
  roles: { reader: ['cases:read'], editor: ['cases:read', 'cases:write'] },
  rules: [
    { id: 'staff', match: { issuer: 'https://auth.acme.com', domain: 'acme.com' }, role: 'reader' },
    { id: 'alice', match: { issuer: 'https://auth.acme.com', email: 'alice@acme.com' }, role: 'editor' },
    { id: 'gone', match: { issuer: 'https://auth.acme.com', sub: '123' }, deny: true },
  ],
  // A ceiling: the ci-bot client keeps only cases:read, whatever its roles grant.
  boundaries: [{ id: 'agents', match: { client: 'ci-bot' }, allow: ['cases:read'] }],
  servers: {
    cases: {
      tools: {
        get_case: 'cases:read',
        update_case: {
          permission: 'cases:write',
          approval: { when: [{ argument: 'priority', equals: 'p0' }] },
        },
        delete_case: false,
      },
      prompts: { triage: 'cases:read' },
      resources: { case: 'cases:read' },
      skills: { 'case-triage': 'cases:read' },
    },
  },
});
```

A price is one of:

- a permission: `'cases:read'`
- `false`: nobody, listed or not
- `{ permission, approval: 'always' }`
- `{ permission, approval: { when: [...] } }`: a person approves when any
  condition holds, or when one cannot be judged. Conditions: `{ argument, above }`,
  `{ argument, below }`, `{ argument, equals }`, `{ argument, in: [...] }`.
  Resources take only `'always'`. Skills take only a permission or `false`.
- `{ permission, requires: [{ permission, when: [...] }] }`: a call whose
  arguments meet a condition also needs that permission, and is refused
  without it. Same conditions, and one that cannot be judged holds. Tools and
  prompts only. It combines with `approval`.

Resources are priced by name; the URI or template comes from the record. A
skill's price covers every file in its folder, including the `SKILL.md`
resources and the `skill://{+path}` template a skills server also lists, so
those need no price of their own. A
misspelt permission in `servers` or `boundaries` fails to compile, because
`definePolicy` types them by the roles (or by a `permissions` catalogue, which
you need when a role grants only `'*'`).

## Check it

```bash
npx mcp-authz check policy.ts                 # contracts/<server>.schema.json beside the policy
npx mcp-authz check policy.ts --contracts ./records --json
npx mcp-authz explain policy.ts --role reader
npx mcp-authz explain policy.ts --identity alice.json   # or - for stdin
npx mcp-authz test policy.ts                  # expectations in mcp-authz.tests.json
```

`check` compiles the policy against each record the way the proxy does at boot,
prints who reaches what per role, and exits 1 on any error. A test file is
`{ "tests": [{ "name", "identity", "expect": { "cases/get_case": "allow" } }] }`
with `allow`, `require-approval` or `deny`.

In code, the same compile:

```ts
import { compile } from 'mcp-authz';
import cases from './contracts/cases.schema.json' with { type: 'json' };
import policy from './policy.js';

const result = await compile({ policy, contracts: { cases } });
if (!result.ok) console.error(result.diagnostics);
```

Pass the imported `.schema.json` as it is. A JSON import needs
`"resolveJsonModule": true` in tsconfig. A policy held as data goes through
`parsePolicy(document, permissions?)`; `definePolicy` on imported JSON does not
compile.

| Diagnostic             | Severity | Meaning                                                        | Fix                                                |
| ---------------------- | -------- | -------------------------------------------------------------- | -------------------------------------------------- |
| `not-recorded`         | error    | A priced label the record lacks                                | Fix the name, or record again                      |
| `no-contract`          | error    | A priced server with no record                                 | `mcp-contract record contracts/<server>.jsonc ...` |
| `bad-template`         | error    | A resource template the proxy cannot match                     | Record it as a `uri`, or fix the upstream          |
| `unassigned`           | warning  | A recorded capability with no price: nobody reaches it         | Price it, or write `false`                         |
| `unused-permission`    | warning  | A role grants what no capability needs                         | Remove it, or price something with it              |
| `server-not-in-policy` | warning  | A contract for a server the policy never names                 | Add it to `servers`, or drop the file              |
| `templates-overlap`    | warning  | Two templates may cover one URI; a read needs both permissions | Expected for nested routes; check the prices       |
| `wildcard`             | note     | A role grants `'*'`                                            | Read what it reaches today                         |

## Drift in CI

```bash
npx -y mcp-contract check contracts/cases.jsonc    # exits 1 on drift
npx -y mcp-contract approve contracts/cases.jsonc  # after reading the diff
```

`check` prints the old and new text of each changed definition, marked
`dangerous`, `breaking` or `additive`. `createMcpProxy` holds the upstream to
the record at runtime: it hides a changed capability and refuses calls to it.
Approving a change means re-recording, then redeploying, or sending
`mcp-authz serve` a `SIGUSR2` when the policy is JSON.

## Mistakes to avoid

- **Seeding prices from annotations** (`readOnlyHint ? 'cases:read' : ...`).
  Annotations are the server's own claims; pricing from them lets the server
  choose its access level. Price each entry yourself.
- **A runtime `JSON.stringify` comparison of live and recorded tools.** The
  proxy does this already; for `gate()`, the snapshot test is the check.

For tests, `compileFlat({ policy, permissions, definitions, server? })` from
`mcp-authz/testing` compiles a one-server policy from a flat map keyed by
label (`get_case`, `prompt:triage`, `resource:case`, `skill:case-triage`) and the
`definitions` `recordCapabilities` returned.

`recordOperations(spec)` from `mcp-authz/openapi` does the same job for an
OpenAPI document (see the mcp-authz-openapi skill).
