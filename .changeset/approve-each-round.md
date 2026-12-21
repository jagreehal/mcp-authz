---
'mcp-authz': minor
---

Approval applies to one round of a call. When a tool asks for more input, the person is asked again and `ApprovalRequest` carries the answers as `inputResponses`. Input sent to a running task with `tasks/update` is approved and audited as a call of the tool that started it.

A refused approval names its reason: `approval_refused`, `approval_timeout` or `approval_unavailable`. The proxy sends it as `error.data.reason`, and `ApprovalRefusedError` has it as `refusal`.

`mcp-authz serve` reloads a JSON policy and its contracts on `SIGUSR2`, and keeps serving the last good ones if the new ones do not compile. It signs callers in as it did at start, so a reload needs no identity provider. `deploymentFrom` in `mcp-authz/config` does the same in your own entry point.
