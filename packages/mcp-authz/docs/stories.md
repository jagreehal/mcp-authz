# User Stories

## src/codemode.story.test.ts

### Code mode over a gated server

### ✅ lets a script call only what its caller may, one check per call

Tags: `code-mode`, `policy`

- **Given** a reader whose code-mode layer wraps their own gated server
- **When** the model writes a script that lists cases and deletes each one
- **Then** the script can name only list_cases, so no delete runs
  > The script holds no handle to delete_case because the server built for this caller never registered it. Filtering type declarations would not be enough; leaving the tool off the server is.
- **And** the one call that ran is audited as the caller, not as the script

### ✅ audits every delete a script makes, each under its own call id

Tags: `audit`, `code-mode`

- **Given** a lead who may delete cases
- **When** one script deletes two cases
- **Then** the audit trail has one record per delete, naming the case

### ✅ asks a person mid-script, and a refusal stops the call

Tags: `approval`, `code-mode`

- **Given** refunds over 20 need a person, and the person says no
- **When** a script refunds 5 and then 50
- **Then** the small refund runs unasked; the large one is put to a person and refused
  > Approval is a server-side callback, so it needs nothing from the code-mode layer or the client.

## src/e2e.story.test.ts

### A published server somebody else wrote, gated per person

### ✅ gives a reader a catalogue that stops at what she may do

Tags: `e2e`, `gate`

- **Given** case-tracker 3.2.0, a server this library did not write

  > The fixture is deliberately not a stub with one tool on it. It registers all four kinds of capability, because the three that are not tools are the ones deployments forget to gate.
  > **What the package registers**

  ```json
  {
    "tools": ["search_cases", "get_case", "update_case"],
    "prompts": ["triage"],
    "resources": ["cases"],
    "resourceTemplates": ["case"]
  }
  ```

- **And** a permission map that puts a price on every one of them

  > gate() throws on a registration it cannot find here, so a partial map fails the boot.
  > **Permission map**

  ```json
  {
    "search_cases": "cases:read",
    "get_case": "cases:read",
    "update_case": "cases:write",
    "close_run": "cases:write",
    "prompt:triage": "cases:read",
    "resource:cases": "cases:read",
    "resource:case": "cases:read"
  }
  ```

- **And** Dana, whom the policy makes a reader
  > Her token is signed by the test issuer and verified against a real JWKS, like any other.
  - **label:** Grants
  - **value:** cases:read
- **When** she connects with a real MCP client and lists all four kinds

  > A real Client on a real Streamable HTTP transport, whose fetch is the handler. Framing, negotiation, SSE and the bearer header are the genuine article; no port is bound.
  > **Catalogue**

    <details>
    <summary>snapshot</summary>

  ```json
  {
    "tools": ["get_case", "search_cases"],
    "prompts": ["triage"],
    "resources": ["cases"],
    "resourceTemplates": ["case"]
  }
  ```

    </details>

- **Then** the two read tools are there, and the write tool is not
- **And** the prompt, the resource and the template she may read all survive the gate
- **And** what she can see, she can actually run
  **get_case C1**

  ```text
  case C1
  ```

### ✅ refuses the write tool even when the client names it without listing

Tags: `e2e`, `gate`, `security`

- **Given** the same reader, and a client that skips tools/list entirely
  > Absence from the catalogue is a context saving, not a security boundary. A model that guessed the name, or a malicious client that read the docs, never consults the list.
- **When** she calls update_case by name
  **What the client got back**

  ```text
  Tool update_case disabled
  ```

- **Then** the server refuses it, so the hidden entry was never what protected the write

### ✅ widens the same catalogue for a lead, from the same server

Tags: `e2e`, `gate`

- **Given** one handler, one permission map, two people
  > Nothing about the server changes between these two connections. The only difference is which token arrives, which is the whole claim this library makes.
- **When** the reader connects
  **Catalogue**

    <details>
    <summary>snapshot</summary>

  ```json
  {
    "tools": ["get_case", "search_cases"],
    "prompts": ["triage"],
    "resources": ["cases"],
    "resourceTemplates": ["case"]
  }
  ```

    </details>

- **And** the lead connects to the very same handler
  **Catalogue**
  - - tools[2]: "update_case"

    <details>
    <summary>snapshot</summary>

  ```json
  {
    "tools": ["get_case", "search_cases", "update_case"],
    "prompts": ["triage"],
    "resources": ["cases"],
    "resourceTemplates": ["case"]
  }
  ```

    </details>

- **Then** update_case has appeared, and nothing else has
- **And** it runs, so the extra grant is real and not a listing artefact

### ✅ gates a capability the server only registers on some deployments

Tags: `e2e`, `gate`

- **Given** the same package with its optional close_run tool switched on
  > A real server registers a different catalogue per configuration — a feature flag, a licence tier, an env var. The map prices every branch, so turning one on cannot quietly widen what a reader sees.
- **When** the reader and the lead each list tools
  **Who sees the optional tool**

  | Caller        | Tools                                          |
  | ------------- | ---------------------------------------------- |
  | Dana (reader) | get_case, search_cases                         |
  | Alice (lead)  | close_run, get_case, search_cases, update_case |

- **Then** the reader does not see it
- **And** the lead does, because the map priced it as a write

### The same guarantees on the seam you own

### ✅ presents an authz-defined server identically to a real client

Tags: `authz`, `e2e`

- **Given** the same policy, over tools you declared rather than wrapped
  > gate() is for code you cannot change; authz() is for code you wrote. This checks the two seams are indistinguishable from outside — the choice is about whose source you can reach, not about how strong the result is.
- **When** the same reader lists tools against it
  **Catalogue**

    <details>
    <summary>snapshot</summary>

  ```json
  {
    "tools": ["get_case"]
  }
  ```

    </details>

- **Then** she sees exactly what the gated server showed her
- **And** and the write tool is refused here too

### A client from before this protocol version

### ✅ is refused by default, and served when the deployment opts in

Tags: `compatibility`, `e2e`

- **Given** an unmodified SDK client, which opens with an initialize handshake
  > Revision 2026-07-28 removed that handshake, and the client shipping today still sends it. So "legacy" here does not mean old software — it means every client you can install now.
  > [SEP-2567 — no initialize handshake](https://modelcontextprotocol.io/specification/2026-07-28)
- **When** it connects to a deployment left on the default setting
  **What the client is told**

  ```text
  Error POSTing to endpoint: {"error":{"message":"Unsupported protocol version: 2025-11-25. No MCP client currently ships without the initialize handshake, so this refuses every client available today. Set legacy: 'stateless' to serve them.","code":-32022,"data":{"supported":["2026-07-28"],"requested":"2025-11-25"}},"jsonrpc":"2.0","id":0}
  ```

- **Then** it is turned away, because `legacy: 'reject'` is the default
- **And** the refusal names the setting that would serve it
  > This is the first thing anybody wiring up the library sees go wrong, and the protocol error alone does not say that a setting exists, let alone which one.
- **And** the same client is served once the deployment sets `legacy: 'stateless'`
- **But** the gate still holds on that path — an older handshake is not a way around it

### A client that cannot prove who it is

### ✅ is turned away before any catalogue exists to filter

Tags: `e2e`, `security`

- **Given** a token minted for a different resource

  > The audience check is what stops a token issued for another service being replayed here. Everything else in this file is about what a verified caller may reach; this is about not being one.
  > **Token audience**

  ```json
  {
    "issued_for": "https://elsewhere.example",
    "this_server": "https://mcp.acme.com/mcp"
  }
  ```

- **When** a client connects with it
  **What the client is told**

  ```text
  Unauthorized
  ```

- **Then** the connection fails, rather than degrading to an anonymous session

### An agent that signs in as itself

### ✅ is refused by default, since its token names no person

Tags: `e2e`, `security`

- **Given** a client-credentials token: a subject, and no email
  **Token claims**

  ```json
  {
    "sub": "claude-tag@clients",
    "gty": "client-credentials"
  }
  ```

- **When** it connects to a server with the default verifier
- **Then** the connection fails: the verifier maps people, and this is not one

### ✅ is served as the subject a rule names, once the deployment opts in

Tags: `e2e`, `policy`

- **Given** a server that accepts tokens without an email, and a rule for this agent

  > A shared agent, such as an assistant in a team chat, holds one credential for everyone it answers. The rule grants it what all of them may read.
  > **The rule**

  ```json
  {
    "match": {
      "sub": "claude-tag@clients"
    },
    "role": "reader"
  }
  ```

- **When** the agent connects
  **Catalogue**

    <details>
    <summary>snapshot</summary>

  ```json
  {
    "tools": ["get_case", "search_cases"],
    "prompts": ["triage"],
    "resources": ["cases"],
    "resourceTemplates": ["case"]
  }
  ```

    </details>

- **Then** it gets the reader's catalogue, and no more

### ✅ matches no email or domain rule, which name people

Tags: `e2e`, `security`

- **Given** a policy that grants everyone at acme.com
  **The rule**

  ```json
  {
    "match": {
      "domain": "acme.com"
    },
    "role": "lead"
  }
  ```

- **When** a person from acme.com connects, and then the agent
- **Then** the person is served and the agent is refused: it has no domain to match

### ✅ is admitted by a rule with no match, which means every verified caller

Tags: `e2e`, `policy`

- **Given** a catch-all rule, on a server that accepts agents

  > Every token the issuer mints for this server passes it, agents included.
  > **The rule**

  ```json
  {
    "role": "reader"
  }
  ```

- **When** the agent connects
- **Then** it is served as a reader

### Building the map this file gates with

### ✅ reads the same capability set the permission map prices

Tags: `e2e`, `gate`

- **Given** case-tracker with every capability its configuration can register
  > A catalogue that varies by configuration has to be recorded with the branches on. Record it with close_run switched off and the map is short by exactly the tool most worth pricing.
- **When** the capabilities are read off the ungated server
- **Then** they are precisely the labels PERMISSIONS gives a price to
  > The two vocabularies are written by different code. This is what keeps them one.

## src/journey.story.test.ts

### ✅ save, switch a tool off, connect, upgrade, refresh: the choice survives

Tags: `journey`, `wrap`

- **Given** a person saves a server's tools and their client entry
- **And** leaves update_case off, as it starts: the server does not say it is read-only
- **When** their client starts the server from the entry it was given
- **Then** update_case is not listed, and calling it is refused
- **And** the server is upgraded and gains a tool
- **And** tools --check notices, and says how to take the change
- **And** they refresh
- **And** their choice survives, the new tool arrives switched off, and check passes
- **And** the client still sees only what they chose

### ✅ a rug pull: an approved tool changes its description, and loses its place until reviewed

Tags: `journey`, `security`, `wrap`

- **Given** a person approves search_cases as "Find cases"
- **And** switches update_case on as well
- **When** the server, under the same name, starts telling the model to read an SSH key
- **Then** the model never sees the new description, and a call is refused
- **And** tools --check shows the words that changed
- **And** they refresh without reading it
- **And** the changed tool is recorded but switched off, so approving it is a deliberate edit

## src/mcp.story.test.ts

### Connecting Claude through Google

### ✅ refuses an unpermitted call with a 403 whether or not scopes are configured

Tags: `audit`, `security`

- **Given** a server whose tools declare permissions, and no scope step-up map
- **When** a reader names the tool it was never shown
- **Then** it is the same actionable 403 a scope-configured server would give
  > Non-registration already makes the tool unreachable, but on its own it answers a probe with the SDK’s "unknown tool" and writes no record. The refusal a person has to explain later is worth naming, and worth auditing.
- **And** the denied attempt reaches the decision sink

### ✅ points an unauthenticated caller at the authorization server

Tags: `discovery`, `oauth`

- **Given** Claude has never seen this server and holds no token
- **When** it calls a tool
- **Then** it is refused with the challenge that starts the whole flow
- **And** the challenge names where to find the resource metadata (RFC 9728)
  > Without this header Claude has nowhere to begin: it cannot guess the authorization server.

### ✅ publishes metadata naming this exact host

Tags: `discovery`, `oauth`

- **Given** a client following the challenge to the metadata document
- **When** it fetches the protected resource metadata
- **Then** the resource is the URL clients actually call
  > Advertise a different host and a conforming client never attaches its token, so the flow loops forever with a valid token it refuses to use. No error says "wrong host".

### ✅ refuses a token minted for a different resource

Tags: `oauth`, `security`

- **Given** a valid, correctly signed token issued for another service
- **When** it is presented here
- **Then** the signature being good is not enough
  > RFC 8707 audience binding: a token is for one resource, not for any resource.

### ✅ refuses someone outside the Workspace domain

Tags: `oauth`, `security`

- **Given** a token for a personal Google account rather than the company one
- **When** they call a tool
- **Then** the domain check refuses them

### ✅ answers a permitted-nowhere person with an actionable 403, not an internal error

Tags: `access`, `security`

- **Given** Leo, who signs in with Google but is not on the access list
- **When** he calls a tool over HTTP
- **Then** he gets a refusal that tells him what to do about it
  > Resolving inside the MCP factory instead makes this a 500: the SDK owns factory failures, so the reason never reaches the caller. Resolve before handing off.

### ✅ challenges for write when Mcp-Name names a mutating tool

Tags: `oauth`, `scopes`

- **Given** Dana holds only the baseline mcp scope
- **When** she calls a tool that needs write, named on Mcp-Name
- **Then** the gate refuses with an actionable insufficient_scope challenge
  > A tool returning isError cannot set WWW-Authenticate, so the client has nothing to step up to.

### Asking a person before a permitted action runs

### ✅ runs a permitted call only once a named person says yes

Tags: `approval`, `security`

- **Given** an editor who already holds cases:delete
  > Approval is not the permission check again. Alice is permitted; the question is whether this particular call should happen, and that is a second person’s to answer.
- **When** she deletes with force, which this tool says needs a person
- **Then** the approver saw who was asking and what it would touch
- **And** the action ran
- **And** the audit trail names the approver, not just the caller
  > One service account downstream, two people upstream. The success event is the only place both of them appear.
- **And** every event says what it is, for a log store that holds both kinds

### ✅ refuses a runtime approval that does not name the approver

Tags: `approval`, `security`

- **Given** an untyped approval adapter that accidentally returns yes without a name
- **When** a destructive call asks that adapter
- **Then** the runtime check fails closed even though TypeScript was bypassed

### ✅ refuses when the person says no, and when nobody answers in time

Tags: `approval`, `security`

- **Given** an approver who declines
- **When** the call is made
- **Then** the handler never runs, and the reason reaches the caller
- **And** silence is a refusal too, so an unanswered request cannot hold a connection open
  > The deadline is what keeps this a library. Nothing has to survive a restart, because a process that dies mid-question takes the open request with it and the action correctly did not happen.
- **And** a sink that throws refuses rather than letting the action through

### ✅ measures the wait for a person, so the log shows what a call really cost

Tags: `approval`, `operations`

- **Given** an approver who takes a moment, as a person does
  > A duration that stopped at the handler would say a destructive call took a millisecond, when it actually held a connection open while somebody decided.
- **When** the call is approved
- **Then** the success event covers the whole wait, not just the handler
- **And** the events are stamped in the order they happened
- **And** the attempt is recorded before the answer, so a refusal still has a start

### ✅ asks nobody for the calls that did not ask for a person

Tags: `approval`

- **Given** the same tool called without force, and a tool that never asks
- **When** both run
- **Then** neither interrupted anyone
  > The predicate reads the arguments, so the cheap path stays as cheap as it was.

### ✅ asks for a person before a prompt, which is a tool call somebody else composed

Tags: `approval`, `security`

- **Given** the destructive call reachable through a prompt as well as directly
  > Gating the tool alone leaves the prompt as a way to reach the same action without a person. A prompt costs what the call it composes costs, approval included.
- **When** the prompt is fetched
- **Then** the same person was asked, and the same refusal reached the caller

### ✅ treats an answer that arrives after the deadline as no answer

Tags: `approval`, `security`

- **Given** an approver who says yes, forty milliseconds too late
  > Fail closed. A yes that arrives after the caller has been told no would run an action nobody is still watching, and the audit trail would disagree with itself.
- **When** the call is made
- **Then** the deadline already answered, and the late yes changes nothing

### ✅ refuses to boot when a capability asks for a person and none can be reached

Tags: `approval`, `operations`

- **Given** a tool declaring approval, and a server built without a sink
- **When** the server is built
- **Then** it fails at boot rather than at the first destructive call

### Gating everything a caller can reach

### ✅ hides the prompt and the resource from someone who may only read

Tags: `access`, `security`

- **Given** a reader, and a prompt that costs the same permission as the write it composes
  > MCP exposes tools, prompts and resources. Gating tools alone leaves two doors open, and a prompt is a tool call somebody else already wrote.
- **When** each of them connects
- **Then** the boot-time check counts all three, keyed so a prompt cannot shadow a tool
- **And** each of them gets a server, carrying only what their permissions cover
  > What the reader is refused is proved over HTTP in the example app, where prompts/list comes back without triage_case.

### Starting up with a policy that does not match the tools

### ✅ refuses to boot rather than serving a tool nobody can reach

Tags: `operations`, `policy`

- **Given** a policy whose roles have drifted from the registered tools
- **When** the server is constructed
- **Then** it throws before serving a request, naming both directions of the drift
  > The compiler already rejects the permission name; this is the same check for a policy loaded from JSON or YAML, where there was never a literal to check.

### ✅ still checks the tools when a factory of your own wraps them

Tags: `operations`, `policy`

- **Given** a context richer than the principal, so createServer wraps the built server
- **When** the wrapper is handed the permissions map the wrapping hid
- **Then** the unreachable tool still fails the boot
- **And** omitting it is how the check goes silent
  > A wrapper is a plain function, so there is no map to read off it. Nothing can tell that apart from a hand-written factory that has no tool list at all.

### Configuring against a real authorization server

### ✅ reads the endpoints off the authorization server instead of a config file

Tags: `oauth`, `operations`

- **Given** an AS that publishes only the OIDC document, as Auth0 and Google do
  > RFC 8414 puts the well-known segment before the issuer path and OIDC appends it. Trying one path only works for about half of the providers people actually use.
- **When** the application discovers it at boot
- **Then** the RFC 8414 location is tried first, then the OIDC one
- **And** the JWKS comes with it, so nothing about the AS is written twice
- **And** a document claiming a different issuer is refused rather than trusted
  > Endpoints from somebody else’s server would send your users there to sign in.
- **And** an AS that publishes nothing fails the boot naming what was tried

### Putting a policy in front of a server somebody else wrote

### ✅ asks for a person before a tool somebody else wrote, and refuses to wire it without a sink

Tags: `approval`, `security`

- **Given** their destructive tool, priced by you, with an approver of yours behind it
  > Their builder knows nothing about approval. The permission map already says what their tools cost; naming one here says which of them wants a second person too.
- **When** a permitted lead calls it
- **Then** the person was asked, and their handler never ran
- **And** naming a tool for approval with no sink fails when it is wired, not at the call
  > The same boot-time refusal `authz` makes, for capabilities it never defined.

### ✅ hides the tools a caller may not use, without changing their code

Tags: `access`, `policy`

- **Given** an MCP server from another package, whose tools declare no permissions
  > The SDK keeps a built server’s tool list private, so nothing can filter what it never saw. Gating the server before it registers needs one hook from its builder.
- **When** a reader connects through the gate
- **Then** their write tool is absent from tools/list for the reader
- **And** the lead sees both, from the same unchanged builder
- **And** their tool calls land in your audit log, which their code never writes
  > TestRail or Jira sees one service account on every call. This is the only record tying the person to what they did.
- **And** a tool nobody priced fails loudly rather than defaulting either way
- **And** an SDK handle that cannot be disabled fails closed

### Reading the body that names the capability

### ✅ never parses a body for a caller it has not authenticated

Tags: `operations`, `security`

- **Given** per-capability scopes, whose selection needs the capability name from the body
  > The scope is checked against the token this request already carries, not by the bearer gate itself, so the read can wait until a valid token has proved somebody is entitled to make this process do work.
- **When** an unauthenticated caller posts far more than the cap
- **Then** the bearer gate refuses it without reading a byte of the body
- **And** the cap still bounds an authenticated caller
- **And** a body that is not JSON at all is a 415 rather than a parse error
  > The SDK asks hand-wired compositions to answer 415 themselves.
- **And** malformed JSON within the cap is still a parse error

### ✅ never lets an unvalidated header pick the scope on a request with no body

Tags: `security`

- **Given** a GET, which carries no body for its routing headers to disagree with
- **When** it arrives claiming a cheap capability
- **Then** the baseline scope applies and the bearer gate still refuses it
  > Only a POST can be checked body against headers, so anything else is held to the baseline rather than to what its headers asked for.

### ✅ survives a routed capability when the resolver mode has no principal

Tags: `resolver`

- **Given** a server whose capabilities carry route permissions
- **And** a gate wired in resolver mode, which decides access itself and has no principal
- **When** somebody calls the routed tool
- **Then** the request is answered rather than crashing on the missing principal

### ✅ requires the step-up scope on a resource reached through a URI template

Tags: `resources`, `scopes`

- **Given** a templated resource priced for a scope beyond the baseline
- **When** a reader holding only the baseline scope reads one instance of it
  **Challenge**

  ```text
  Bearer error="insufficient_scope", error_description="Insufficient scope", scope="mcp cases:sensitive", resource_metadata="https://mcp.acme.com/.well-known/oauth-protected-resource/mcp"
  ```

- **Then** the step-up is demanded, even though the key is a template and the request a URI
  > The scope map is keyed by the template as registered; the request carries one concrete URI. An exact-string lookup between the two silently skips the step-up.

## src/openapi.story.test.ts

### An API you already have, gated per person

### ✅ hands each caller a document that stops at what they may do

Tags: `openapi`

- **Given** case-tracker 3.2.0, described by the OpenAPI document it already ships

  > No server is introspected and nothing is generated: the document is the catalogue, and it is already in the repository.
  > **Operations in the document**

  ```json
  ["createCase", "deleteCase", "getCase", "listCases", "searchCases"]
  ```

- **And** a permission map that puts a price on every operation

  > An operation missing from this map fails the boot, so a new route cannot arrive unpriced.
  > **Permission map**

  ```json
  {
    "listCases": "cases:read",
    "searchCases": "cases:read",
    "getCase": "cases:read",
    "createCase": "cases:write",
    "deleteCase": "cases:delete"
  }
  ```

- **When** Dana the reader and Alice the lead each fetch the document
  **One document, two readers**

  | Caller        | What the document offers                                                        |
  | ------------- | ------------------------------------------------------------------------------- |
  | Dana (reader) | GET /cases, GET /cases/search, GET /cases/{id}                                  |
  | Alice (lead)  | GET /cases, POST /cases, GET /cases/search, GET /cases/{id}, DELETE /cases/{id} |

- **Then** Dana is offered the three reads and nothing else
- **And** Alice, from the same document, is offered the write and the delete too
- **And** what the document offers, the API actually serves
  **GET /cases/C1234**

    <details>
    <summary>snapshot</summary>

  ```json
  {
    "served": "GET /cases/C1234"
  }
  ```

    </details>

### ✅ refuses the operation an agent never saw, when it names it anyway

Tags: `openapi`, `security`

- **Given** the same reader, and a client that never fetched the document
  > A smaller document is a context saving, not a boundary. An agent that guessed the path, or a client written against last month`s spec, never asks.
- **When** she deletes a case anyway
  **What she got back**

    <details>
    <summary>snapshot</summary>

  ```json
  {
    "error": "forbidden",
    "reason": "policy_denied",
    "error_description": "dana@acme.com matches no rule in the permission 'cases:delete', so they hold no permissions. Ask an administrator to grant them a role."
  }
  ```

    </details>

- **Then** the request is refused, naming the permission she lacks

### ✅ refuses a route the document does not describe

Tags: `openapi`, `security`

- **Given** an endpoint somebody added to the app and left out of the spec
  > The failure this prevents is the quiet one: a route nobody described is a route nobody priced, and passing it through would make the undescribed case the unguarded case.
- **When** the lead, who may do everything, calls it
  **What she got back**

    <details>
    <summary>snapshot</summary>

  ```json
  {
    "error": "not_found",
    "error_description": "POST /cases/C1234/export is not in the document this server gates, so it is refused. Describe it in the OpenAPI document, or serve it outside this wrapper."
  }
  ```

    </details>

- **Then** it is refused even for her, and the refusal says what to do about it

### ✅ will not start when the document describes an operation nobody priced

Tags: `boot`, `openapi`

- **Given** a document that grew an operation, and a map that did not
  > The everyday drift: somebody adds a route, and the map that prices it is a separate file.
- **When** the server is built
- **Then** it refuses to boot, naming the operation
- **And** the map you start from is generated from the document, priced so it cannot be forgotten
  **toPermissionsModule(recordOperations(spec))**

  ```ts
  // Generated from a recorded catalogue. Replace every TODO with a real permission.

  export const PERMISSIONS = {
    closeCase: 'TODO:unassigned',
    createCase: 'TODO:unassigned',
    deleteCase: 'TODO:unassigned',
    getCase: 'TODO:unassigned',
    listCases: 'TODO:unassigned',
    searchCases: 'TODO:unassigned',
  } as const;

  export type Permission = (typeof PERMISSIONS)[keyof typeof PERMISSIONS];
  ```

### ✅ records who called what, in the same event shape as the MCP side

Tags: `audit`, `openapi`

- **Given** an audit sink, and a downstream API that sees one service account
  > This event is the only place the person appears. The API behind it was called by the gateway, with the gateway`s credential.
- **When** Alice opens a case
  **What was recorded**

    <details>
    <summary>snapshot</summary>

  ```json
  [
    {
      "type": "mcp_authz.audit.v1",
      "callId": "<call id>",
      "issuer": "https://auth.acme.com",
      "sub": "auth0|alice@acme.com",
      "kind": "operation",
      "name": "createCase",
      "permission": "cases:write",
      "resource": "/cases",
      "email": "alice@acme.com",
      "decision": "allow",
      "phase": "attempt",
      "at": "<timestamp>"
    },
    {
      "type": "mcp_authz.audit.v1",
      "callId": "<call id>",
      "issuer": "https://auth.acme.com",
      "sub": "auth0|alice@acme.com",
      "kind": "operation",
      "name": "createCase",
      "permission": "cases:write",
      "resource": "/cases",
      "email": "alice@acme.com",
      "decision": "allow",
      "phase": "success",
      "at": "<timestamp>",
      "durationMs": "<ms>"
    }
  ]
  ```

    </details>

- **Then** the trail names her, the operation, and what it cost
- **And** both events of the call carry one id, which is what joins them later
  > Correlating an attempt with its outcome by identity and timestamp breaks under exactly the concurrency that makes the question worth asking.

## src/policy.story.test.ts

### Deciding what a caller may do

### ✅ grants nothing to someone no rule matches

Tags: `policy`, `security`

- **Given** a policy that opens the company domain and names one editor
- **Then** a colleague gets the domain role
- **And** the named editor gets both roles, and the permissions union
- **And** an outsider gets nothing at all
  > There is no default setting to get wrong. Matching no rule means no permissions, and a policy that fails open is invisible: it works for everybody, including the people it was written to exclude.

### ✅ lets deny win over a grant that nobody tidied up

Tags: `policy`, `security`

- **Given** a contractor who left, denied by subject but still on the editor rule
- **When** they connect
- **Then** deny wins, and it is keyed to the subject rather than the email
  > The half-finished revocation is the realistic one. Denying by `sub` also survives the email being reassigned to a new joiner.

### ✅ matches an IdP group claim so the list is maintained in one place

Tags: `policy`

- **Given** a policy keyed to a group the identity provider already maintains
- **Then** an array claim matches when it contains the value
- **And** somebody in a different group is refused without being named anywhere

### ✅ matches a namespaced claim whose own name contains dots

Tags: `policy`

- **Given** the namespaced claim an IdP actually emits
  > Auth0 writes group memberships to a URL-shaped claim. Treating the name as a dotted path splits it at `https://acme` and matches nothing, so the rule looks correct and silently grants no one.
- **Then** the literal claim name wins over splitting it on dots

### ✅ refuses to start on a policy that cannot mean what it says

Tags: `operations`, `policy`

- **Given** a rule naming a role that was renamed or never existed
- **Then** it throws at construction, naming the rule and the role
- **And** a repeated permission is tidied rather than fatal
  > Everything downstream is a set, so a repeat changes nothing. Failing the boot over it punishes a policy assembled from JSON, where a duplicate is somebody else's bug.
- **And** a rule that grants nothing is a mistake rather than a subtle deny
- **And** runtime-loaded match values are validated before the first request

### Reconciling the policy against the tools at startup

### ✅ reports drift in both directions

Tags: `operations`, `policy`

- **Given** a role granting a permission no tool requires
- **And** a tool requiring a permission no role grants
- **When** the server boots
- **Then** the unreachable tool is fatal
  > A tool no role can reach is dead code that looks live. A gateway cannot run this check — it does not learn the tool list until traffic arrives.
- **And** the unused permission is only a warning
  > Granting a role ahead of the tool that will use it is how a staged rollout works. Failing the boot on it teaches people to add dummy tools to deploy.
- **And** a policy that matches its tools starts silently

## src/proxy.story.test.ts

### createMcpProxy

### ✅ returns 401 before the upstream is contacted when there is no bearer

Tags: `proxy`, `security`

- **When** a client connects with no bearer token
  **What the client got back**

  ```text
  Version negotiation failed: the server requires authorization (HTTP 401)
  ```

- **Then** the proxy refuses it and the upstream is never called

### ✅ returns 403 when the policy grants nothing

Tags: `policy`, `proxy`

- **When** someone whose policy role grants no permissions connects
- **Then** the proxy refuses before forwarding

### ✅ filters tools/list to what the reader may reach

Tags: `catalogue`, `proxy`

**Catalogue**

<details>
<summary>snapshot</summary>

```json
{
  "tools": ["get_case", "search_cases"],
  "prompts": ["triage"],
  "resources": ["cases"],
  "resourceTemplates": ["case"]
}
```

</details>

- **Then** read tools survive and write tools are hidden

### ✅ hides a tool whose definition changed since it was recorded, and refuses its calls

Tags: `proxy`, `security`

- **Given** search_cases was priced as "Find cases", and the upstream has since rewritten it
- **Then** the reader is not shown it, though their permission covers it
- **And** onSecurityEvent receives the change, with a hash of each definition and how much it matters
  **Security event**

  ```json
  {
    "type": "mcp_authz.security.v1",
    "at": "2026-12-06T18:42:49.238Z",
    "event": "definition_changed",
    "kind": "tool",
    "name": "search_cases",
    "recordedHash": "d7ceb4e5100f3220da102eb93840397075bc31b014d082b5d0a6fab6c7dc9ffc",
    "liveHash": "4a728d1a1a6cf9ff3199085a534e9dc29f0d52ad8ece2e28b6e34bfcdc7b8c93",
    "severity": "dangerous",
    "reasons": ["description changed"]
  }
  ```

- **And** a call naming it anyway never reaches the upstream

### ✅ forwards a permitted tools/call

Tags: `proxy`

- **When** the reader calls a read tool
  **get_case C1**

  ```text
  case C1
  ```

- **Then** the upstream answer comes back through the proxy

### ✅ refuses a denied tools/call before the upstream runs

Tags: `proxy`, `security`

- **When** the reader names a write tool without listing first
- **Then** the proxy refuses it and the upstream is never asked for the call

### ✅ filters prompts and resources the same way as tools

Tags: `catalogue`, `proxy`

- **Then** the reader sees the read catalogue across all four kinds

### ✅ returns insufficient_scope when the token lacks a required step-up scope

Tags: `proxy`, `scopes`

- **When** the lead calls a write tool with only the baseline scope
  **What the client got back**

  ```text
  {"error":"insufficient_scope","error_description":"Insufficient scope"}
  ```

- **Then** the proxy asks for the missing scope instead of forwarding

### ✅ refuses anything but a POST, without asking the upstream

Tags: `proxy`, `security`

- **When** a client opens the GET stream older protocol versions used
- **Then** it is refused, and nothing reached the upstream on the service credential

### ✅ refuses a request without 2026-07-28 routing headers

Tags: `proxy`, `security`

### ✅ refuses a method nobody decided how to authorize, without forwarding it

Tags: `proxy`, `security`

### ✅ prices a completion as the prompt it completes

Tags: `proxy`, `security`

- **Given** triage is a prompt only writers may use
- **When** a reader asks to complete one of its arguments
- **Then** the completion handler never runs

### ✅ prices each resource a subscription names, as a read of it

Tags: `proxy`, `security`

### ✅ refuses a body that repeats a key, which parsers resolve differently

Tags: `proxy`, `security`

- **When** a body names close_run, then get_case, under the same key
- **Then** it is refused before anything decides which one it meant

### ✅ checks a definition before the first call, when nothing has been listed

Tags: `proxy`, `security`

- **Given** an upstream that rewrote search_cases while the proxy was down
- **When** a client calls it straight away, from a catalogue it cached earlier
- **Then** the proxy lists the upstream itself first, and refuses the call
- **And** an unchanged tool is checked the same way, and then called

### ✅ marks a filtered listing private, whatever the upstream said about sharing it

Tags: `proxy`, `security`

### ✅ removes the upstream's instructions when they differ from the record

Tags: `proxy`, `security`

- **Given** instructions recorded as "Search before you read a case."
- **When** the upstream rewrites them, every tool unchanged
- **Then** the client receives none, and the log says why

### ✅ filters JSON listing responses from the upstream

Tags: `catalogue`, `proxy`

### ✅ refuses a POST whose routing headers disagree with its body

Tags: `proxy`, `security`

- **Given** a reader who may not write
- **When** they label a write call as a harmless listing in the Mcp-Method header
  **What the client got back**

  ```json
  {
    "jsonrpc": "2.0",
    "error": {
      "code": -32020,
      "message": "Bad Request: the request headers and body disagree: the body names method tools/call but the Mcp-Method header names tools/list",
      "data": {
        "mismatch": {
          "header": "tools/list",
          "body": "the body names method tools/call but the Mcp-Method header names tools/list"
        }
      }
    },
    "id": 1
  }
  ```

- **Then** the proxy refuses it rather than trusting the header
- **And** the upstream never sees the smuggled call

### ✅ authorises a resources/read by URI, template included

Tags: `proxy`, `resources`

- **When** the reader reads the static resource the catalogue offered her
- **Then** the upstream answer comes back
- **And** she reads one that only a URI template covers
- **And** the template matches and the read is allowed

### ✅ refuses a resources/read that no priced URI covers

Tags: `proxy`, `security`

- **When** the reader names a URI outside every priced resource
  **What the client got back**

  ```text
  Error POSTing to endpoint: {"error":"forbidden","reason":"policy_denied","error_description":"dana@acme.com matches no rule in the capability 'secrets://payroll' is not priced in the permission map, so they hold no permissions. Ask an administrator to grant them a role."}
  ```

- **Then** the proxy refuses it and the upstream never sees the read

### ✅ does not put the upstream framing headers on a body it rewrote

Tags: `proxy`, `streaming`

**Framing**

<details>
<summary>snapshot</summary>

```json
{
  "contentLength": null,
  "contentEncoding": null,
  "actualBytes": 167
}
```

</details>

- **Then** the stale length and encoding are dropped rather than copied onto the shorter body

### ✅ does not forward the caller credentials meant for the proxy

Tags: `proxy`, `security`

- **When** a browser-borne request arrives carrying a session cookie
  **Upstream saw**

    <details>
    <summary>snapshot</summary>

  ```json
  {
    "cookie": null,
    "authorization": "Bearer service-token"
  }
  ```

    </details>

- **Then** the upstream gets the service credential and none of the caller cookies

### ✅ lets a genuine failure reach the host instead of flattening it to a 500

Tags: `operations`, `proxy`

- **When** a step fails for a reason that is nobody policy decision
  **What escaped the proxy**

  ```text
  TypeError: upstream DNS exploded
  ```

- **Then** the original error propagates, with its type and message intact
  > A refusal is a considered answer and is returned. A bug is not, and belongs to whatever runs this process — swallowing it into a 500 would lose the stack that explains it.

### ✅ holds a completion and a subscription to the scopes of what they reach

Tags: `proxy`, `scopes`, `security`

- **Given** triage and the case resource each need a step-up scope
- **When** a reader with only the baseline scope reaches them indirectly
- **Then** both are challenged for the scope a direct request would need, and nothing is forwarded

### ✅ refuses arguments outside the approved inputSchema, before the upstream runs

Tags: `proxy`, `security`

### ✅ requires a resource step-up scope, matched by URI against the label it was keyed by

Tags: `proxy`, `scopes`

- **When** a reader with only the baseline scope reads a resource priced for step-up
  **Challenge**

  ```text
  Bearer error="insufficient_scope", error_description="Insufficient scope", scope="mcp cases:sensitive", resource_metadata="https://mcp.acme.com/.well-known/oauth-protected-resource/mcp"
  ```

- **Then** the proxy asks for the missing scope rather than serving the read
  > The scope map is keyed by label, and the request carries a URI. Looking one up as the other is a step-up that silently never happens.

### ✅ refuses a URI a privileged template also covers, whatever the map order

Tags: `proxy`, `security`

- **Given** a broad readable template listed before a narrow privileged one
- **When** a reader reads a URI both of them match
- **Then** the proxy refuses, because it cannot know which one the upstream will route to

### ✅ filters an SSE listing whatever shape the event framing takes

Tags: `proxy`, `streaming`

**What reached the client**

```text
event: message
data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"description":"Find cases","inputSchema":{"properties":{},"type":"object"},"name":"search_cases"}],"cacheScope":"private"}}


```

- **Then** the write tool is gone from the stream, not merely from the JSON shape

### ✅ refuses a listing it cannot read rather than passing it through

Tags: `proxy`, `security`

- **When** the upstream answers a listing in a content type the proxy cannot filter
  **What reached the client**

  ```text
  {"jsonrpc":"2.0","id":1,"error":{"code":-32010,"message":"Bad Gateway: this catalogue could not be filtered — tools/list came back as 'text/plain'."}}
  ```

- **Then** the catalogue is withheld rather than served unfiltered
  > Failing open here would hand every caller the full catalogue on a content-type change.

### ✅ delivers a filtered event before the upstream stream has finished

Tags: `proxy`, `streaming`

- **When** the upstream sends one event and then holds the connection open
  **First event through**

  ```text
  data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"description":"Find cases","inputSchema":{"properties":{},"type":"object"},"name":"search_cases"}],"cacheScope":"private"}}


  ```

- **Then** the filtered event arrives while the stream is still open
- **And** the write tool never appears in it

### ✅ filters an SSE listing framed with bare carriage returns and a byte-order mark

Tags: `proxy`, `streaming`

**What reached the client**

```text
event: message
data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"description":"Find cases","inputSchema":{"properties":{},"type":"object"},"name":"search_cases"}],"cacheScope":"private"}}
```

- **Then** the catalogue is filtered rather than passed through unread

### ✅ refuses an SSE event that never ends rather than growing to hold it

Tags: `proxy`, `security`

- **When** an upstream sends an event with no terminator, larger than the cap
  **What reached the client**

  ```text
  event: message
  data: {"jsonrpc":"2.0","id":1,"error":{"code":-32010,"message":"Bad Gateway: this catalogue could not be filtered — tools/list sent an event over 512 bytes."}}


  ```

- **Then** the proxy stops rather than buffering whatever the upstream sends
  > Otherwise a broken or hostile upstream decides how much memory this process spends.

### ✅ filters an SSE listing whose two line endings differ from each other

Tags: `proxy`, `streaming`

**What reached the client**

```text
event: message
data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"description":"Find cases","inputSchema":{"properties":{},"type":"object"},"name":"search_cases"}],"cacheScope":"private"}}


```

- **Then** the boundary is recognised and the catalogue filtered, without waiting for EOF

### ✅ refuses an oversized event whether or not its terminator shares a chunk

Tags: `proxy`, `security`

**What reached the client**

```text
event: message
data: {"jsonrpc":"2.0","id":1,"error":{"code":-32010,"message":"Bad Gateway: this catalogue could not be filtered — tools/list sent an event over 512 bytes."}}


```

- **Then** the cap holds regardless of how the transport happened to split it
  > A limit that depends on chunk boundaries is a limit an upstream can choose to miss.

### ✅ answers an unfilterable event under the id the client is waiting on

Tags: `proxy`, `streaming`

- **When** the upstream sends an event the proxy cannot read
  **Error envelope**

    <details>
    <summary>snapshot</summary>

  ```json
  {
    "id": 1,
    "jsonrpc": "2.0",
    "error": {
      "code": -32010,
      "message": "Bad Gateway: this catalogue could not be filtered — tools/list carried an unreadable event."
    }
  }
  ```

    </details>

- **Then** the error carries the request id, so the caller stops waiting on it
  > An error with id null matches no pending request. A client that ignores it leaves the original listing outstanding for as long as the stream stays open.

### ✅ refuses a JSON catalogue larger than the cap instead of buffering it

Tags: `proxy`, `security`

- **When** the upstream answers a listing with a body far over the cap
  **What reached the client**

  ```text
  {"jsonrpc":"2.0","id":1,"error":{"code":-32010,"message":"Bad Gateway: this catalogue could not be filtered — tools/list was over 512 bytes or not readable as JSON-RPC."}}
  ```

- **Then** the cap applies to what comes back, not only to what goes out
  > It is advertised as bounding a message in either direction, so it has to.

### ✅ measures the event cap in bytes, not in UTF-16 units

Tags: `proxy`, `security`

**What reached the client**

```text
event: message
data: {"jsonrpc":"2.0","id":1,"error":{"code":-32010,"message":"Bad Gateway: this catalogue could not be filtered — tools/list sent an event over 700 bytes."}}


```

- **Then** a cap in bytes is enforced in bytes, whatever alphabet the content is in
  > Otherwise the advertised limit is three times larger for anyone not writing ASCII.

### ✅ finds an event boundary split across two chunks

Tags: `proxy`, `streaming`

**What reached the client**

```text
event: message
data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"description":"Find cases","inputSchema":{"properties":{},"type":"object"},"name":"search_cases"}],"cacheScope":"private"}}


```

- **Then** the event is recognised and filtered without waiting for the stream to end

### ✅ counts bytes correctly when multibyte characters straddle chunks

Tags: `proxy`, `streaming`

- **Then** the byte cap still refuses it, counted over the reassembled event

### createMcpProxy deadlines and audit

### ✅ stops a forwarded call at the deadline and answers 504

Tags: `operations`, `proxy`

- **Given** an upstream that never answers get_case, and a 50ms deadline
- **When** the reader calls get_case
  **What the client receives**

  ```json
  {
    "id": 1,
    "error": { "message": "The upstream did not answer within 50ms.", "code": -32000 },
    "jsonrpc": "2.0"
  }
  ```

- **Then** the proxy stops the upstream request and records the call as a failure

### ✅ stops the upstream request when the client hangs up

Tags: `operations`, `proxy`

- **Given** an upstream that never answers get_case, and no deadline
- **When** the client disconnects while the call is in flight
- **Then** the proxy cancels the request it made to the upstream

### ✅ records a forwarded call as an attempt and its outcome, under one callId

Tags: `audit`, `proxy`

- **When** the reader lists the tools, calls get_case and reads a case
  **onAudit**

  ```json
  [
    {
      "type": "mcp_authz.audit.v1",
      "callId": "<call id>",
      "issuer": "https://auth.acme.com",
      "sub": "auth0|dana@acme.com",
      "kind": "tool",
      "name": "get_case",
      "permission": "cases:read",
      "decision": "allow",
      "email": "dana@acme.com",
      "domain": "acme.com",
      "phase": "attempt",
      "at": "<timestamp>"
    },
    {
      "type": "mcp_authz.audit.v1",
      "callId": "<call id>",
      "issuer": "https://auth.acme.com",
      "sub": "auth0|dana@acme.com",
      "kind": "tool",
      "name": "get_case",
      "permission": "cases:read",
      "decision": "allow",
      "email": "dana@acme.com",
      "domain": "acme.com",
      "phase": "success",
      "at": "<timestamp>",
      "durationMs": "<ms>"
    },
    {
      "type": "mcp_authz.audit.v1",
      "callId": "<call id>",
      "issuer": "https://auth.acme.com",
      "sub": "auth0|dana@acme.com",
      "kind": "resource",
      "name": "case",
      "permission": "cases:read",
      "decision": "allow",
      "email": "dana@acme.com",
      "domain": "acme.com",
      "resource": "cases://case/C1",
      "phase": "attempt",
      "at": "<timestamp>"
    },
    {
      "type": "mcp_authz.audit.v1",
      "callId": "<call id>",
      "issuer": "https://auth.acme.com",
      "sub": "auth0|dana@acme.com",
      "kind": "resource",
      "name": "case",
      "permission": "cases:read",
      "decision": "allow",
      "email": "dana@acme.com",
      "domain": "acme.com",
      "resource": "cases://case/C1",
      "phase": "success",
      "at": "<timestamp>",
      "durationMs": "<ms>"
    }
  ]
  ```

- **Then** each invocation is an attempt and a success; the listing records nothing

### ✅ records an upstream error status as a failure

Tags: `audit`, `proxy`

- **When** the upstream answers get_case with a 500
- **Then** the call is recorded as a failure carrying the status

### ✅ answers 504 when the deadline falls while the answer is still arriving

Tags: `operations`, `proxy`

- **Given** an upstream that sends get_case headers at once, then stalls mid-body
- **When** the reader calls get_case with a 50ms deadline
- **Then** the client gets a 504 carrying its request id, and the call is a failure

### ✅ records the outcome when the answer has arrived, not when its headers do

Tags: `audit`, `proxy`

- **Given** a resource read whose answer streams through unscreened, and stalls mid-body
- **Then** headers alone record nothing past the attempt
- **When** the deadline falls while the client reads the body
- **And** the call is recorded as a failure, with the deadline as the reason

### ✅ does not run a call the audit log refused to record

Tags: `audit`, `proxy`, `security`

- **When** the audit sink throws on the attempt
- **Then** the caller gets a 503 and the upstream never sees the call

### createMcpProxy upstream credential per person

### ✅ forwards each call with the key the bearer function picks for that person

Tags: `proxy`, `upstream`

- **Given** a bearer function that hands writers a write key and everyone else a read key
- **When** the reader and the lead each call get_case
  **Credential on each upstream request**

  ```
  server/discover Bearer read-key
  server/discover Bearer catalogue-key
  tools/list Bearer catalogue-key
  prompts/list Bearer catalogue-key
  resources/list Bearer catalogue-key
  resources/templates/list Bearer catalogue-key
  tools/call Bearer read-key
  server/discover Bearer write-key
  tools/call Bearer write-key
  ```

- **Then** each call reaches the upstream with that person's key; the proxy's own reads use neither

## src/resource-overlap.story.test.ts

### Reading a URI that an exact resource and a template both cover

### ✅ demands the exact resource’s scope too, registered broad first

Tags: `oauth`, `scopes`, `security`

- **Given** Dana holds both permissions but only the broad template’s scope
- **When** she reads the URI the exact payroll resource serves
- **Then** the gate challenges for the payroll scope instead of running the exact handler
- **And** the payroll scope alone is not enough either: the template’s scope is demanded too
- **And** with every matching scope she gets the payroll contents

### ✅ demands the exact resource’s scope too, registered exact first

Tags: `oauth`, `scopes`, `security`

- **Given** Dana holds both permissions but only the broad template’s scope
- **When** she reads the URI the exact payroll resource serves
- **Then** the gate challenges for the payroll scope instead of running the exact handler
- **And** the payroll scope alone is not enough either: the template’s scope is demanded too
- **And** with every matching scope she gets the payroll contents

### ✅ refuses a principal missing the exact resource’s permission, registered broad first

Tags: `access`, `security`

- **Given** a reader granted only the broad template’s permission, holding every scope
- **When** she reads the payroll URI
- **Then** the policy refuses naming the unmet admin permission

### ✅ refuses a principal missing the exact resource’s permission, registered exact first

Tags: `access`, `security`

- **Given** a reader granted only the broad template’s permission, holding every scope
- **When** she reads the payroll URI
- **Then** the policy refuses naming the unmet admin permission

### ✅ serves a URI only the template covers on the template’s scope alone

Tags: `oauth`, `scopes`

- **Given** a reader holding only the template’s permission and scope
- **When** she reads a URI the exact resource does not cover
- **Then** the template serves it, with no payroll scope or admin permission asked for

## src/wrap.story.test.ts

### wrap

### ✅ hides a denied tool from the listing

Tags: `wrap`

- **Given** a stdio server with three tools, wrapped with --deny delete_case
- **When** the client lists tools
- **Then** the denied tool is not there and the others are

### ✅ refuses a call to a hidden tool without reaching the upstream

Tags: `security`, `wrap`

- **Given** a wrapped server with delete_case denied
- **When** the client names the hidden tool anyway
- **Then** it gets an error that says wrap blocked it
- **And** a visible tool still runs, and only it reached the upstream

### ✅ shows only allowed tools, says what it hid, and names a typo

Tags: `dx`, `wrap`

- **Given** a wrapped server with --allow search_cases,serch_cases
- **When** the client lists tools
- **Then** only the allowed tool is listed
- **And** stderr says what was hidden, and that one name matched nothing

### ✅ with recorded definitions, hides an allowed tool the record never saw

Tags: `security`, `wrap`

- **Given** an allow list naming update_case, and a record that predates it
- **When** the client lists tools
- **Then** only the tool whose definition was approved is shown

### ✅ sends a hidden changed tool to OpenTelemetry as a security event

Tags: `otel`, `security`, `wrap`

- **Given** an OpenTelemetry SDK is registered, and search_cases was approved with other words
- **When** the client lists tools
- **Then** a span carries the change under the names autotel-audit uses, with hashes and no definition
  **Span attributes**

  ```json
  {
    "autotel.security": true,
    "security.event": "llm.manifest.suspicious",
    "security.category": "llm",
    "security.outcome": "blocked",
    "security.severity": "critical",
    "security.reason": "definition_changed",
    "mcp_authz.event": "mcp_authz.security.v1",
    "security.target_type": "tool",
    "security.target_id": "search_cases",
    "security.definition_hash": "42367bdde46f7cc42480816d8b0abaf819185421cd09260a1363c33fa63a664b",
    "mcp_authz.drift.severity": "dangerous",
    "security.recorded_definition_hash": "cb9c669bb523e2c0f642f71089071030298697c09ba4c5b794d0be76a9da0583",
    "autotel.sampling.tail.evaluated": true,
    "autotel.sampling.tail.keep": true,
    "autotel.security.force_keep": true
  }
  ```

### ✅ reports each new definition of a changed tool once, however often it is listed

Tags: `otel`, `security`, `wrap`

- **Given** search_cases approved as A, and a server that describes it as B, B again, then C
- **When** the client lists tools three times
- **Then** B and C each raise one event and one log line; the repeated B raises none

### ✅ checks a definition before a call made without listing first

Tags: `security`, `wrap`

- **Given** search_cases approved as something other than what the server now says
- **When** the client calls it without ever listing
- **Then** wrap lists the server itself, refuses the call, and the server never runs it

### ✅ checks a tool on the second page of a modern server, keeping the protocol fields

Tags: `security`, `wrap`

- **Given** a server that lists update_case on page two and wants _meta on every request
- **When** the client calls update_case straight away
- **Then** wrap reads both pages, finds it unchanged, and the call runs

### ✅ answers a call whose recorded schema cannot be checked, and keeps running

Tags: `security`, `wrap`

- **When** the client calls the tool, then pings
- **Then** the call is refused with a reason, and wrap is still there to answer

### ✅ refuses a request whose id it could not match to the answer

Tags: `security`, `wrap`

- **When** a listing and a call carry an id past 2^53
- **Then** both are refused, with the id echoed exactly, and neither reaches the server

### ✅ says once how to add autotel when an endpoint is set without it, and wraps anyway

Tags: `dx`, `otel`, `wrap`

- **Given** an OTLP endpoint in the environment and no autotel to load
- **When** wrap runs and the client lists tools
- **Then** the hint is logged once and the wrap still serves the client

### ✅ starts and flushes telemetry only when an endpoint is set

Tags: `otel`, `wrap`

- **Given** a loader that records what it starts and flushes
- **When** wrap starts without an endpoint, then with a traces endpoint and a service name
- **Then** only the second starts autotel, under that name, and flushes it

### ✅ tells autotel where each signal goes, as the OTLP variables say

Tags: `otel`, `wrap`

- **Given** a loader that records the options autotel would be started with
- **When** wrap starts with only a traces endpoint, then with a base endpoint and headers
- **Then** a signal endpoint is used as written, and the base gets /v1/<signal> with the shared headers

### ✅ exits non-zero, saying why, when the upstream cannot start

Tags: `dx`, `wrap`

- **Given** a wrap whose upstream command does not exist
- **Then** it exits 1 rather than hanging, and names the command

### ✅ exits once the client goes away, with the upstream exit code

Tags: `wrap`

- **Given** a connected client
- **When** the client closes its end
- **Then** the upstream exits cleanly and wrap reports its code

### wrap, at the edges of the protocol

### ✅ reads a message the way the server does: one line per newline, whatever the text holds

Tags: `security`, `wrap`

- **Given** a wrapped server with delete_case denied
- **When** a call carries U+2028 in an argument, and the listing carries it in descriptions
- **Then** the call reaches the server whole, and the listing still comes back filtered

### ✅ refuses a batch rather than forwarding calls it did not check

Tags: `security`, `wrap`

- **Given** a wrapped server with delete_case denied
- **When** a client sends the denied call inside a JSON-RPC batch
- **Then** wrap refuses the batch, and nothing reaches the server

### ✅ refuses a line it cannot parse rather than forwarding it unchecked

Tags: `security`, `wrap`

- **Given** a wrapped server with delete_case denied
- **When** a client sends a line that is not valid JSON
- **Then** wrap answers with a parse error, and nothing reaches the server

### ✅ refuses a message with a duplicate key, so the two sides cannot read different calls

Tags: `security`, `wrap`

- **Given** a wrapped server with delete_case denied
- **When** a client names two tools in one call, one of them spelled with an escape
- **Then** wrap answers that request with an error, and nothing reaches the server

### ✅ forwards an allowed call byte for byte, so large numbers keep every digit

Tags: `wrap`

- **Given** a wrapped server
- **When** a client calls a visible tool with an id larger than a double can hold exactly
- **Then** the server receives exactly what was sent

### ✅ filters a listing even when the server reuses its id for a request of its own

Tags: `security`, `wrap`

- **Given** a server that sends roots/list with the same id as the pending tools/list
- **When** the client lists tools
- **Then** the server's request passes through, and the listing is still filtered

### ✅ stops a server that ignores the end of its input, rather than hanging

Tags: `wrap`

- **Given** a server that ignores both EOF and SIGTERM
- **When** the client disconnects
- **Then** wrap escalates to SIGKILL and exits

### ✅ stops the server when wrap itself is told to stop

Tags: `wrap`

- **Given** a running server, and a client that has not disconnected
- **When** wrap receives a signal
- **Then** the server does not outlive it

### ✅ stops the real server, not just the launcher in front of it

Tags: `security`, `wrap`

- **Given** a launcher, like npx, that started a server which ignores SIGTERM
- **When** wrap is told to stop
- **Then** by the time wrap exits, the server is gone too

### ✅ finishes stopping the server when the client has already closed its end

Tags: `wrap`

- **Given** a client whose end of the pipe is closed, as on disconnect
- **When** the client disconnects and the server says one last thing
- **Then** wrap skips the write and still stops the server

### ✅ reaps the server when its launcher exits before the client disconnects

Tags: `security`, `wrap`

- **Given** a launcher that starts a persistent server and immediately exits 23
- **When** wrap observes the launcher exit with client input still open
- **Then** the descendant is gone and the launcher exit code is preserved

### ✅ drops messages that arrive while it is shutting down

Tags: `wrap`

- **Given** a wrap that has started to stop
- **When** the client sends one more request
- **Then** wrap still finishes stopping the server
