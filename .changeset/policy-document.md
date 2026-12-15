---
'mcp-authz': minor
'mcp-contract': minor
---

A policy is one document: roles, rules, servers and boundaries, checked with `definePolicy` and compiled against recorded contracts with `compile` or `compileOrThrow`. A price can ask a person every time or under conditions on the call's arguments (`approval: { when: [...] }`). Boundaries cap what an agent or client can do for a person. `composePolicies` merges policy modules.

The CLI checks, explains, tests and compares policies. `diff --no-new-access` fails a pull request that gives anyone new access, and `--no-trust-boundary-changes` does the same for deployment changes. `serve` runs a deployment from `mcp-authz.config.json`: one server, or a portal over several, with optional code mode, token exchange per caller and DPoP. Login providers live in `mcp-authz/login`.

mcp-contract exports `recordFrom`, `recordAt` and `parseVerbatim`, so a worker without a filesystem can read a recorded contract.
