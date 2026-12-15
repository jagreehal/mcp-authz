---
'mcp-authz': minor
'mcp-contract': minor
---

Each package now ships its full set of agent skills, led by a typed `policy.ts`. A test checks that every import a skill shows is a real export.

`parsePolicy(input, permissions?)` reads a policy from JSON, an environment variable or any value TypeScript cannot see into, runs the checks `definePolicy` runs, and types the result by the permission names you pass.

`compile` and `compileOrThrow` take a contract as the `.schema.json` mcp-contract wrote, imported as it is, and check each definition in it. `mcp-authz serve` finds `mcp-authz.policy.ts`, and `mcp-authz diff --base <ref>` reads a `policy.ts` from git.

`mcp-contract record` creates the folder it writes to, and `definitionsFrom` reads a contract given as its `.schema.json` or as its definitions by label.

The proxy and portal support skills, tasks, and calls that ask for input or a file. A policy prices a skill by name under `servers.<name>.skills`, and the price covers every file in its folder. `mcp-contract record` records each skill with the digest of every file, and the proxy and `wrap` hold skills to that record. A task answers only to the person who started it. When a tool call asks for input or a file, the client holds the upstream's `requestState` sealed to the caller and the call, and approval is asked once across the rounds. Set `requestStateKey` and share a `tasks` store when more than one instance serves a proxy.
