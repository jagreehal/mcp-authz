---
name: mcp-authz-proxy
description: Gate a remote MCP server per user with mcp-authz (createMcpProxy, record, definePolicy). Use when putting OAuth sign-in and per-role tool access in front of an MCP server reached by URL, pricing a recorded permissions.ts, or reading `mcp-authz record --check` drift in CI.
---

# Gating a remote MCP server

`createMcpProxy` from `mcp-authz/proxy` verifies the caller's token, maps them
to roles with a policy, shows each person only the capabilities their roles can
reach, and forwards to the upstream on a service credential.

## Record and price

1. `npx mcp-authz record --upstream <url> --token <bearer> --out src/permissions.ts`
   writes `PERMISSIONS` (every capability priced `TODO:unassigned`),
   `DEFINITIONS` and `RESOURCE_URIS`.
2. Replace each TODO with a permission such as `cases:read`. A trailing
   `// the server claims: read-only` or `destructive` comment is the server's
   own annotation. It is a hint, not a fact; the specification says not to
   decide tool use from it. Propose prices, and let the user decide anything
   destructive or unclear.
3. Write the policy with `definePolicy({ roles, rules })`, then run
   `npx mcp-authz check policy.json --capabilities src/permissions.ts`. It runs
   the same reconciliation as boot: a capability no role can reach fails.
4. `npx mcp-authz explain policy.json --identity alice.json --capabilities src/permissions.ts`
   answers why a person gets what they get.

Pass `permissions`, `definitions` and `resourceUris` from that module to
`createMcpProxy`. It refuses to boot on a priced capability with no definition.

## Drift

`npx mcp-authz record --upstream <url> --check src/permissions.ts` compares
the live server with the record, worst first:

- `dangerous`: more can reach the server or model (a wider input schema,
  reworded description or instructions, a withdrawn `readOnlyHint`), or a
  priced capability has no record.
- `breaking`: a capability went away, an input rejects calls it took, or an
  output changed shape.
- `additive`: a new capability, refused until priced.

`--fail-on dangerous` (or `breaking`) sets what fails CI. Whatever passes, the
proxy hides a changed capability until it is re-recorded, so re-record (step 1,
keeping the prices) only after the user has read the diff.

Pass `onSecurityEvent` (or `createOtelAuthzSinks().onSecurityEvent`) to
`createMcpProxy` to record each hidden definition, with its recorded and live
hashes, and each withheld or flagged answer. The event types
(`McpContractSecurityEvent`) come from `mcp-contract`, and
`createOtelSecuritySink` from `mcp-contract/otel`.

For a stdio server, use `mcp-contract wrap` from the mcp-contract package.
