---
name: mcp-authz-permission-map
description: >
  Use when pricing the capabilities an MCP server offers with mcp-authz:
  recordCapabilities and the flat map gate() takes, mcp-contract record and the
  policy document's servers section for createMcpProxy, mcp-authz check, and
  catching an upstream that changes underneath you.
metadata:
  type: core
  library: mcp-authz
  library_version: '0.1.0'
  sources:
    - 'jagreehal/mcp-authz:packages/mcp-authz/src/testing.ts'
    - 'jagreehal/mcp-authz:packages/mcp-authz/src/compile.ts'
    - 'jagreehal/mcp-authz:packages/mcp-authz/src/cli.ts'
---

# mcp-authz — record → price → check

Every capability a server offers needs a price. Do not type the list twice;
read it off the server.

- **Your own server, `gate()`**: a flat map, `label → permission`, checked
  against `recordCapabilities` in a test.
- **An upstream behind `createMcpProxy`**: the `servers` section of the policy
  document, compiled against the contract `mcp-contract record` wrote.

## Setup

### A server you build

```ts
import { recordCapabilities } from 'mcp-authz/testing';

const { names, definitions } = await recordCapabilities(() => buildServer(TEST_CONFIG));

expect(names).toEqual(Object.keys(PERMISSIONS).sort());
expect(definitions).toMatchSnapshot();
```

```ts
export const PERMISSIONS = {
  get_case: 'cases:read',
  'prompt:triage': 'cases:read',
  'resource:case': 'cases:read',
} as const;
```

Labels are the bare tool name, `prompt:<name>` and `resource:<name>`, resource
templates included. Write the map `as const` in a `.ts` file so `gate()`
infers the permission union and a typo is a compile error.
`@modelcontextprotocol/client` ships with `mcp-authz`, so this needs nothing
extra installed.

### A server you can only reach by URL

```bash
npx -y mcp-contract record contracts/cases.jsonc \
  --url https://vendor.example/mcp --header 'Authorization: Bearer ${TOKEN}'
```

That writes `contracts/cases.jsonc` and `contracts/cases.schema.json`. The
`"x-mcp-contract-tools"` map holds every tool, prompt, resource and template as
served, by the same labels, plus `server:instructions` and `server:package`.
Price them in the policy document:

```json
"servers": {
  "cases": {
    "tools": { "get_case": "cases:read", "update_case": "cases:write", "delete_case": false },
    "prompts": { "triage": "cases:read" },
    "resources": { "case": "cases:read" }
  }
}
```

An entry is a permission, `false` (disabled),
`{ "permission": "...", "approval": "always" }`, or
`{ "permission": "...", "approval": { "when": [{ "argument": "amount", "above": 20 }] } }`
(conditions: `above`, `below`, `equals`, `in`; approval when any holds).
Resources are priced by name; the URI or template comes from the record, and a
resource takes only `"always"`.

### The policy document

```json
{
  "version": 1,
  "roles": { "reader": ["cases:read"], "editor": ["cases:read", "cases:write"] },
  "rules": [
    { "id": "staff", "match": { "issuer": "https://auth.acme.com", "domain": "acme.com" }, "role": "reader" },
    {
      "id": "alice",
      "match": { "issuer": "https://auth.acme.com", "email": "alice@acme.com" },
      "role": "editor"
    },
    { "id": "gone", "match": { "issuer": "https://auth.acme.com", "sub": "123" }, "deny": true }
  ],
  "boundaries": [{ "id": "agents", "match": { "client": "ci-bot" }, "allow": ["cases:read"] }],
  "servers": { "cases": { "tools": { "get_case": "cases:read" } } }
}
```

`version` is 1, the only format. A rule's `match` takes `issuer`, `sub`,
`client`, `email`, `domain` and `claim` (`{ "path.to.claim": "value" }`); every
field must hold, and `email` and `domain` match only a verified address. Every
matching rule's roles add up, and one matching `deny: true` rule takes them all
away. A boundary is a ceiling: whoever it matches keeps only the permissions in
`allow`, and it never grants. An optional `permissions` array is the
catalogue: a role, boundary or price naming anything else is an error.
`definePolicy(document)` (from `mcp-authz`) validates it and types the
permissions; `compile({ policy, contracts })` or `compileOrThrow` checks it
against the records. In code, read a record with `recordFrom(json)` from
`mcp-contract`.

```bash
npx mcp-authz check policy.json   # reads contracts/<server>.schema.json beside it
```

## Core Patterns

### Build the server ungated

A gated server answers per principal, so recording one hands you a map missing
exactly the capabilities that most need a price. `recordCapabilities` connects a
real client over an in-memory pair and asks. The answer is the one a caller
gets, in whichever protocol version your server negotiates. `mcp-contract
record --url` lists with a service credential, which is shown everything, so
that record is complete too.

### What check reports

`check` compiles the policy against each record. A priced capability the record
lacks is an error (`not-recorded`), as is a server with no record
(`no-contract`). A recorded capability the policy does not name is a warning
(`unassigned`): nobody reaches it until you price it or write `false`. It prints
who reaches what, per role, and exits 1 on any error.

### Drift, in CI

```bash
npx -y mcp-contract check contracts/cases.jsonc   # exits 1 on drift
npx -y mcp-contract approve contracts/cases.jsonc # after reading the diff
```

`check` prints the old and new text of each changed definition and instructions,
marked `dangerous`, `breaking` or `additive`. `gate()` already throws at boot
on a capability with no permission, which covers a dependency adding a tool. It
cannot see a tool that keeps its name and changes underneath — a description
carrying injected instructions, or an input schema widened to accept more under
a permission you already granted. `definitions` (and the record) hold the whole
definition as served (key order sorted, `_meta` and `icons` left out), so that
lands as a diff of the exact words on a pull request.

## Common Mistakes

### CRITICAL Seeding permissions from tool annotations

Wrong:

```ts
const permission = tool.annotations?.readOnlyHint ? 'cases:read' : 'cases:write';
```

The MCP specification is explicit that annotations are hints, not guarantees,
and that clients should never make tool-use decisions from annotations on an
untrusted server. Seeding a permission from one lets the server being priced
decide its own access level. That is why nothing is guessed and every entry
starts unassigned.

Source: packages/mcp-authz/src/testing.ts

### HIGH Hand-rolling a definitions check at runtime

Wrong:

```ts
if (JSON.stringify(liveTool) !== JSON.stringify(recorded.get_case)) throw new Error('drift');
```

In front of an upstream, `createMcpProxy` already holds the upstream to the
record its compiled policy was built from: it hides a capability whose
definition changed (warning with the fields), and refuses calls to it with a 403. With `gate()` in your own server, the snapshot test is the check; your
lockfile pins what runs. Re-recording is how a change is approved.

Source: packages/mcp-authz/src/proxy.ts

### MEDIUM Pricing a capability the record lacks

A typo'd or stale name in `servers` does not compile:

```text
  not-recorded  'get_cse' is priced, but the contract for 'cases' has no record of it, so a change to it would go unnoticed. Record the server again.
```

The proxy refuses to boot on the same error. Fix the name, or re-record.

Source: packages/mcp-authz/src/compile.ts

### Quick experiments

`compileFlat({ policy, permissions, definitions, server? })` from
`mcp-authz/testing` builds a one-server compiled policy from a flat label map,
for tests. A deployment prices `servers` in the policy document instead.

See also: mcp-authz-gate/SKILL.md: the flat map's main consumer
See also: mcp-authz-proxy/SKILL.md: serving from a compiled policy

## From an OpenAPI document

`recordOperations(spec)` from `mcp-authz/openapi` (`record_operations` in
Python) builds a scaffold from a document rather than a running server, keyed
by `operationId`. `toPermissionsModule` from `mcp-authz/openapi` renders it as
a starting map.

See also: mcp-authz-openapi/SKILL.md — gating the API that document describes
