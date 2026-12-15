# Sign-in example

`createMcpProxy` behind Google, Microsoft, Okta, Clerk or GitHub sign-in. You
run no authorization server. People sign in with an account they already have,
the proxy asks the provider whose token it is, and one policy decides which
tools each person sees.

```
MCP client ──provider's access token──▶ this proxy ──UPSTREAM_TOKEN──▶ upstream MCP server
                                            │
                                            └─ "issued for me?" + "whose is it?" ──▶ provider
```

## Demo: Claude with Google sign-in

Add this as a connector in Claude, sign in with Google, and two people get
different tools. `pnpm demo` runs everything in one process: the fake
[test-server](../test-server) as the upstream, and this proxy in front of it.

| Who      | Role   | Sees in Claude                                                         |
| -------- | ------ | ---------------------------------------------------------------------- |
| `USER_A` | reader | `search_cases`, `get_case`, `count_cases`, `get_account`               |
| `USER_B` | editor | the reader's tools plus `update_case` and `transfer_credit`            |
| Anyone   | none   | a 403: they can sign in with Google, but the policy gives them nothing |

The admin tools (`delete_case`, `run_query`, payroll) are granted to no one, so
neither user ever sees them. The rules are in `demoPolicy` in `src/demo.ts`.

1. **Run it once to get your URL and the values for Google.**

   ```bash
   pnpm --filter mcp-authz-login-example demo
   ```

   It runs `opentunnel route add 8500 --name mcp` (safe to repeat) to get a
   public HTTPS URL from [OpenTunnel](https://github.com/anomalyco/opentunnel),
   then prints what to enter in Google Cloud Console and in Claude. Set
   `MCP_PUBLIC_URL` to use another host instead.

2. **Create the Google OAuth client** with the printed values. The tunnel URL
   goes nowhere in Google: Google sends the browser back to Claude, and this
   server only checks tokens.

3. **Put the client ID and the two people in `apps/login-example/.env`**, then
   run `pnpm demo` again:

   ```bash
   GOOGLE_CLIENT_ID=….apps.googleusercontent.com
   USER_A=you@company.com
   USER_B=colleague@company.com
   ```

   The server only needs the client ID. It checks that each token was issued
   to that client. The secret goes into Claude.

4. **Add the connector in Claude.** Go to **Settings → Connectors → Add custom
   connector**. Enter the URL the demo printed, and under **Advanced settings**
   enter the Google client ID and secret. Click **Connect** and sign in with
   Google.

5. **Show it.** As User A, ask Claude to "transfer 50 credit". It
   has no tool that can do that. Sign in as User B (in another browser
   profile, or disconnect and reconnect) and ask again. The tool is there and
   the call goes through.

**Without Claude.** `pnpm demo:client` signs in the way any MCP client would,
here with the [AI SDK](https://ai-sdk.dev/docs/ai-sdk-core/mcp-tools), and
prints the tools that person gets. Add
`http://localhost:8765/oauth/callback` to the Google client's redirect URIs and
`GOOGLE_CLIENT_SECRET` to `.env`, then run it once as each user:

```bash
pnpm --filter mcp-authz-login-example demo:client              # lists the tools
pnpm --filter mcp-authz-login-example demo:client --transfer   # User B: calls transfer_credit
```

It is the quickest way to check the Google sign-in before showing it in
Claude. In your own app, the redirect URI is your app's callback, and each
signed-in user needs their own token store; see `src/client.ts`.

Google gives Claude an opaque access token. For every new token, the proxy
asks Google's `tokeninfo` whether it was issued to your client, then asks
`userinfo` whose token it is.

## Run the test

```bash
pnpm --filter mcp-authz-login-example test
```

The test starts the `emulate` emulator for each provider and
[test-server](../test-server) as the upstream. For each provider it opens the
sign-in page, picks an account, exchanges the code with PKCE, connects as an MCP
client and checks what that person gets:

| Who             | Rule in `src/policy.ts`           | Served                                                                          |
| --------------- | --------------------------------- | ------------------------------------------------------------------------------- |
| `dana@foo.com`  | `domain: 'foo.com'` → reader      | `count_cases`, `get_account`, `get_case`, `search_cases`; a write gets a 403    |
| `alice@foo.com` | `email: 'alice@foo.com'` → editor | the reader's tools plus `transfer_credit` and `update_case`, and the write runs |
| `sam@other.com` | none                              | a 403                                                                           |

All five providers share `src/policy.ts`, whose `servers.cases` prices each
capability, and the contract recorded in `src/contracts/cases.schema.json`.
`proxyFor` compiles the two at boot. The providers come from `mcp-authz/login`.

## Check it with MCP Inspector

`pnpm smoke:inspector` starts a local OpenID issuer, the test-server and the real
`mcp-authz serve`, then uses the pinned MCP Inspector CLI as three people. It checks that
Dana lists and calls only the read tools, Alice also gets the write tools, Sam is refused,
and a forged token is refused. Run `pnpm build` first. Inspector needs Node ^22.23.4,
^24.22.1 or >=26.12.1.

Inspector's ad-hoc runs speak the legacy protocol by default. This proxy serves MCP
2026-07-28 only, so pass `--protocol-era modern` (or `auto`) when you point Inspector at it
yourself.

## Two questions per token

These providers issue opaque access tokens, so the proxy asks the provider
about each one. Whose is it? Did the provider issue it for this server, as
opposed to another app the same person uses?

| Provider  | Whose is it                       | Issued for this server                                                                    | Covered by     |
| --------- | --------------------------------- | ----------------------------------------------------------------------------------------- | -------------- |
| Okta      | userinfo                          | introspection: `aud` equals this server's URL                                             | the emulator   |
| Google    | userinfo                          | `tokeninfo`: `aud` equals your client ID                                                  | a stubbed test |
| GitHub    | `/user`, primary verified address | `POST /applications/{client_id}/token`                                                    | a stubbed test |
| Microsoft | Graph `/me`, `userPrincipalName`  | opt in with `allowUnboundTokens`, or use Entra tokens for your app ID with `jwksVerifier` | the emulator   |
| Clerk     | userinfo                          | opt in with `allowUnboundTokens`                                                          | the emulator   |

A provider with no `issuedHere` check starts only when you pass
`allowUnboundTokens: true` (`ALLOW_UNBOUND_TOKENS=1`). That flag accepts any
token the provider issues to the person, for any app.

Where the provider reports expiry (Google `tokeninfo`, Okta introspection), the
token's `expiresAt` is the provider's, and an expired token gets a 401 so the
client signs in again. Other providers get one hour, and the provider refuses
an expired token at the next lookup.

A verified token is remembered for a minute, never past its expiry, so a
client's burst of requests costs one lookup. A revoked token keeps working
until its entry lapses. Pass `cacheMs: 0` to `providerLogin` to ask the provider
on every request.

The test sends a forged token to the Google emulator (with `strict_scopes`) and
the Okta emulator, which answer it with a 401. Each emulator gets a fixed port
so it advertises a URL the proxy can reach.

## Run it against a provider

1. Register an OAuth app with the provider for this server alone. Add your MCP
   client's callback as a redirect URI.
2. Record your upstream:
   `npx -y mcp-contract record src/contracts/cases.jsonc --url "$UPSTREAM_URL" --header 'Authorization: Bearer ${UPSTREAM_TOKEN}'`
3. Edit `src/policy.ts`: the roles and rules, and a price for each capability
   under `servers.cases`. `npx mcp-authz check src/policy.ts` compiles it
   against the record.
4. Start the proxy:

```bash
export MCP_PUBLIC_URL=http://localhost:8500/mcp
export PROVIDER=okta                          # google | microsoft | okta | clerk | github
export PROVIDER_URL=https://acme.okta.com     # Okta org or Clerk frontend API; an emulator URL otherwise
export OKTA_AUTH_SERVER_ID=mcp                # an authorization server whose audience is MCP_PUBLIC_URL
export OKTA_CLIENT_AUTH=client_secret_basic   # Okta's default; client_secret_post if the app uses it
export OAUTH_CLIENT_ID=…
export OAUTH_CLIENT_SECRET=…
export UPSTREAM_URL=https://vendor.example.com/mcp
export UPSTREAM_TOKEN=…
pnpm --filter mcp-authz-login-example dev
```

The proxy advertises each provider's scopes in its 401 challenge and its
discovery document: `openid email` for Google, Okta and Clerk, `User.Read` for
Microsoft (Graph `/me`), and `user:email` for GitHub (`/user/emails`).

For Okta, the proxy calls the introspection endpoint as your app. Set
`OKTA_CLIENT_AUTH` to match the app's **Client authentication** setting:
`client_secret_basic` (Okta's default for a web app) or `client_secret_post`.

Enter the client ID and secret in your MCP client's connector settings.
