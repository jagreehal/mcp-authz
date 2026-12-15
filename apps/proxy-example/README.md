# MCP proxy example

`createMcpProxy` from `mcp-authz/proxy` sits in front of a URL-only upstream MCP
server. People authenticate with your authorization server; the proxy verifies
their token, runs your policy, filters catalogue listings, and forwards
permitted calls with a service credential.

## Record → price → check → proxy

```bash
# 1. Record the upstream (service credential). Writes src/contracts/cases.jsonc
#    and src/contracts/cases.schema.json.
npx -y mcp-contract record src/contracts/cases.jsonc \
  --url "$UPSTREAM_URL" \
  --header 'Authorization: Bearer ${UPSTREAM_TOKEN}'

# 2. Price each capability under servers.cases in src/policy.json, then commit.

# 3. Compile the policy against the record, with no server running.
npx mcp-authz check src/policy.json

# 4. Point this example at the upstream and your AS.
export MCP_PUBLIC_URL=http://127.0.0.1:8300/mcp
export OAUTH_ISSUER=https://auth.example.com
export OAUTH_AUTHORIZATION_ENDPOINT=https://auth.example.com/authorize
export OAUTH_TOKEN_ENDPOINT=https://auth.example.com/token
export OAUTH_JWKS_URI=https://auth.example.com/.well-known/jwks.json
export UPSTREAM_URL=https://vendor.example.com/mcp
export UPSTREAM_TOKEN=service-token

pnpm --filter mcp-authz-proxy-example dev
```

Claude (or any MCP client) dials `MCP_PUBLIC_URL`. The proxy dials `UPSTREAM_URL`
with `UPSTREAM_TOKEN`.

The proxy speaks MCP 2026-07-28 only, so the client must too. A client that
still opens with the 2025 `initialize` handshake gets a 400, and the upstream
must answer a 2026-07-28 client, because that is how the proxy lists it.

`src/proxy.ts` compiles `src/policy.json` against
`src/contracts/cases.schema.json` at boot and passes the result to
`createMcpProxy` as `compiled`, with `server: 'cases'`. The policy's `servers`
section prices each tool, prompt and resource; a capability the record holds and
the policy does not name is unreachable. The record is also what each
capability said when you recorded it: the proxy hides and refuses one whose
definition has since changed, and logs which fields moved. Before a call to a
capability it has not checked in the last minute, the proxy lists the upstream
itself, so a client that calls without listing is held to the record too. The
upstream's instructions are removed when they differ from the recorded
`server:instructions`. `npx -y mcp-contract check src/contracts/cases.jsonc`
shows what changed; `mcp-contract approve` re-records to approve it.

## Deploy to Cloudflare Workers

```bash
pnpm --filter mcp-authz-proxy-example build
wrangler secret put UPSTREAM_TOKEN
wrangler secret put AUDIT_HASH_KEY
pnpm --filter mcp-authz-proxy-example deploy
```

Set `[vars]` in `wrangler.toml` for public URLs and OAuth metadata. Keep
`UPSTREAM_TOKEN` and `AUDIT_HASH_KEY` as secrets. `AUDIT_HASH_KEY` keys the
digests of user identifiers on spans; without it, spans carry no user identity.
