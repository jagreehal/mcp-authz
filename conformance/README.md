# MCP Authz conformance

`conformance/v2` is the language-neutral behavioral interface shared by every
MCP Authz implementation. A package may use its ecosystem's native types and
MCP SDK, but it must produce the outcomes recorded here.

The fixtures are versioned independently from npm or PyPI packages. Changing an
existing expected outcome is a conformance-breaking change; add a new version
when implementations cannot support both meanings at once.

Current fixture groups:

- `policy/decisions.json`: identity-to-principal decisions, including deny
  precedence, claim matching and wildcard grants.
- `policy/explanations.json`: the same policy again, pinning which rules
  produced each decision. Two implementations can agree on what a caller may do
  and still disagree about why, and an index that points at the wrong rule sends
  an administrator to the wrong line.
- `policy/validation.json`: malformed policies that must fail during startup.
- `policy/matching.json`: how `email`, `domain` and claims match, by rule id:
  an exact local part, a case-folded domain, verified email only, and `hd`
  only as a claim.
- `compile/compile.json`: a policy compiled against recorded contracts. Pins
  the diagnostic codes, each capability's decision, and the digests. The
  digests are RFC 8785 JSON hashed with SHA-256, so a bundle id read in one
  language names the policy another language checked.
- `diff/diff.json`: who gains or loses access between two policies, and how many
  identity classes the analysis tried. The count pins the enumeration, so both
  languages cover the same identities.
- `canonicalisation/rfc8785.json`: the canonical JSON vectors those digests
  rest on, including UTF-16 key order and ECMAScript number output.
- `protocol/scopes.json`: scope selection for tools, prompts, resources and skills.
- `protocol/routing.json`: the trusted 2026 request-routing ladder used before
  per-capability scope enforcement, a task's id held to `Mcp-Name` included.
- `audit/events.json`: the two records both packages emit, by type string and
  JSON key. A deployment running both languages holds them in one store for
  years, so a renamed key is a broken query rather than a detail.
- `definitions.json`: which fields of a recorded definition count as changed.
  Key order alone is no change, and `_meta` and `icons` are not recorded, so
  both packages compare a record with a live listing the same way.

Each language package owns its implementation and native tooling. The fixtures
are the seam: both packages read these files rather than copying the behaviour
into a second set of assertions, which is what keeps a policy decision meaning
the same thing in either language.

Approval and per-capability scope step-up are deliberately absent here. A
fixture pins what a policy decides about an identity, and neither of those is a
policy decision: one asks a person about a particular call, the other is an HTTP
challenge about a token.

Run both adapters with:

```bash
pnpm test:conformance      # TypeScript, src/conformance.test.ts
pnpm verify:python         # Python, tests/test_conformance.py among the rest
```
