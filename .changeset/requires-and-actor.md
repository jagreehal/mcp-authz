---
'mcp-authz': minor
---

A capability in a policy document can ask for a further permission by a call's arguments: `{ permission: 'metrics:read', requires: [{ permission: 'data:eu', when: [{ argument: 'region', equals: 'EU' }] }] }`. The proxy enforces it on calls, completions and tasks. `decide` returns the requirements a caller lacks as `missing`, `decisionAt(decision, args)` settles a decision for one call, `mcp-authz diff` and `check` report it, and a policy test takes `arguments`.

Audit and decision records name the agent beside the person: `client` is the OAuth client and `actor` is the token's `act.sub` (RFC 8693). `Principal` carries both, and the OpenTelemetry sinks write `mcp_authz.client` and `mcp_authz.actor.hash`.

Conditions read an argument sent as `null` as one left out. The evaluator is `mcp-authz-evaluator/3`, so bundle digests are new: re-record any you pin.
