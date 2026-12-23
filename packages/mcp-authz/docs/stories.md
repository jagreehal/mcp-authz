# User Stories

## src/boundaries.story.test.ts

### a boundary caps what an agent can do for anyone

### ✅ lets a lead write directly, but only read through the triage agent
Tags: `boundaries`

- **When** a lead updates a case directly, and then through triage-bot
- **Then** the direct call is allowed; the agent call is outside its boundary, which is named

### ✅ shows dropping a boundary as new access, for the agent it capped
Tags: `boundaries`, `diff`

- **When** the triage-bot boundary is removed
- **Then** the diff is an expansion, witnessed by an identity acting through triage-bot

### ✅ reads the client from a token only when its issuer is trusted to vouch for it
Tags: `boundaries`

- **When** the same token, carrying client_id claude, is verified with and without trustClientId
- **Then** only the trusted verifier sets the client a boundary can key on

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

## src/conditions.story.test.ts

### approval only for the calls that need it

### ✅ asks a person about a call on a VIP case, and lets the others through
Tags: `approval`, `conditions`

- **Given** update_case needs approval only when its id is one of the VIP cases
- **When** alice updates C1, then VIP-1
- **Then** a person was asked about VIP-1 only

### ✅ asks about an amount written more precisely than a number can hold, and reads 20.0 as 20
Tags: `approval`, `conditions`, `security`

- **Then** 20.000000000000001 asks a person; 20, 20.0 and 2e1 do not; 25 does

### diff over approval conditions

### ✅ shows raising an approval threshold as new access, for the amounts that no longer need a person
Tags: `conditions`, `diff`

- **When** the threshold moves from 20 to 50
- **Then** the diff is an expansion, witnessed by an amount between them

### a permission only some arguments need

### ✅ refuses a call whose arguments need a permission the caller lacks, and lets the rest through
Tags: `conditions`, `proxy`, `security`

- **Given** get_case costs cases:read, and also cases:write when its id is VIP-1
- **When** dana, who holds only cases:read, reads C1 and then VIP-1
- **Then** C1 is read, VIP-1 is refused before it reaches the upstream, and the tool stays listed
- **And** alice, who holds cases:write, reads VIP-1

### ✅ holds a completion to every requirement of its prompt, since it carries no call to judge
Tags: `conditions`, `proxy`, `security`

- **Given** the triage prompt costs cases:read, and also cases:write when its case is VIP-1
- **When** dana, who holds only cases:read, asks to complete one of its arguments
- **Then** the completion handler never runs for her, and runs for alice, who holds cases:write

### ✅ shows dropping a requirement as new access, for the arguments it covered
Tags: `conditions`, `diff`

- **When** get_case stops asking for cases:write on VIP-1
- **Then** readers gain the calls it covered, and adding it back only narrows

## src/config.story.test.ts

### a deployment config

### ✅ serves the policy from a config that names its secrets but holds none
Tags: `config`

- **Given** a config whose upstream credential is env(UPSTREAM_TOKEN)
    **mcp-authz.config.ts**
    
    ```json
    {
      "url": "https://mcp.acme.com/mcp",
      "login": {
        "provider": "oidc",
        "issuer": "https://auth.acme.com"
      },
      "servers": {
        "upstream": {
          "url": "https://upstream.vendor.com/mcp",
          "bearer": {
            "$env": "UPSTREAM_TOKEN"
          }
        }
      },
      "audit": "off"
    }
    ```
    
- **When** a reader lists the tools
- **Then** they get the reader tools, and the upstream sees only the service credential

### ✅ refuses a plain http upstream URL given through the environment, before any credential is sent
Tags: `config`, `security`

- **Given** the upstream URL is env(UPSTREAM_URL), set to plain http on a remote host
- **Then** validation names the variable and its value, and the deployment will not start

### a deployment reloaded in your own entry point

### ✅ keeps a running task with the person who started it, from one build to the next
Tags: `config`, `tasks`

- **Given** deploymentFrom with no tasks store of its own
- **When** the policy is built again and the person polls their task
- **Then** the new build still knows whose task it is

## src/dpop.story.test.ts

### a deployment that requires DPoP

### ✅ serves a bound token with a fresh proof from its key
Tags: `dpop`

- **When** the client sends Authorization: DPoP with a proof signed by the bound key
- **Then** the listing comes back

### ✅ refuses a Bearer token, even with a good proof, saying DPoP is required
Tags: `dpop`


### ✅ refuses a stolen token whose proof is signed by another key
Tags: `dpop`

- **When** someone holding only the token signs a proof with their own key
- **Then** it is refused: the token is bound to the owner key

## src/e2e.story.test.ts

### A published server somebody else wrote, gated per person

### ✅ gives a reader a catalogue that stops at what she may do
Tags: `e2e`, `gate`

- **Given** case-tracker 3.2.0, a server this library did not write
    > The fixture is deliberately not a stub with one tool on it. It registers all four kinds of capability, because the three that are not tools are the ones deployments forget to gate.
    **What the package registers**
    
    ```json
    {
      "tools": [
        "search_cases",
        "get_case",
        "update_case"
      ],
      "prompts": [
        "triage"
      ],
      "resources": [
        "cases"
      ],
      "resourceTemplates": [
        "case"
      ]
    }
    ```
    
- **And** a permission map that puts a price on every one of them
    > gate() throws on a registration it cannot find here, so a partial map fails the boot.
    **Permission map**
    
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
    **Catalogue**
    
    <details>
    <summary>snapshot</summary>
    
    ```json
    {
      "tools": [
        "get_case",
        "search_cases"
      ],
      "prompts": [
        "triage"
      ],
      "resources": [
        "cases"
      ],
      "resourceTemplates": [
        "case"
      ]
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
      "tools": [
        "get_case",
        "search_cases"
      ],
      "prompts": [
        "triage"
      ],
      "resources": [
        "cases"
      ],
      "resourceTemplates": [
        "case"
      ]
    }
    ```
    
    </details>
    
- **And** the lead connects to the very same handler
    **Catalogue**
    - + tools[2]: "update_case"
    
    <details>
    <summary>snapshot</summary>
    
    ```json
    {
      "tools": [
        "get_case",
        "search_cases",
        "update_case"
      ],
      "prompts": [
        "triage"
      ],
      "resources": [
        "cases"
      ],
      "resourceTemplates": [
        "case"
      ]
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
    
    | Caller | Tools |
    | --- | --- |
    | Dana (reader) | get_case, search_cases |
    | Alice (lead) | close_run, get_case, search_cases, update_case |
    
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
      "tools": [
        "get_case"
      ]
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
    [SEP-2567 — no initialize handshake](https://modelcontextprotocol.io/specification/2026-07-28)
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
    **Token audience**
    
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
    **The rule**
    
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
      "tools": [
        "get_case",
        "search_cases"
      ],
      "prompts": [
        "triage"
      ],
      "resources": [
        "cases"
      ],
      "resourceTemplates": [
        "case"
      ]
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
    **The rule**
    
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

## src/exchange.story.test.ts

### per-user upstream tokens

### ✅ forwards the caller's own exchanged token, never theirs or a shared key, and reuses it
Tags: `exchange`

- **When** dana lists the tools twice
- **Then** the upstream sees only the exchanged token, obtained once, for her token

### ✅ sends no secret to an authorization server whose metadata names another issuer
Tags: `exchange`

- **When** the upstream's metadata names a different issuer
- **Then** no token request is made, so the secret never leaves, and nothing is forwarded

### ✅ gets an identity assertion grant from the IdP, then redeems it at the upstream (ID-JAG)
Tags: `exchange`


### a contract checked per upstream credential

### ✅ checks each caller catalogue, so one caller passing does not pass the next
Tags: `contract`, `exchange`, `security`

- **Given** an upstream credential exchanged per caller, and a search changed only in Bob catalogue
- **When** Alice calls search, then Bob does
- **Then** Alice passes, Bob is refused, and each catalogue was read with that caller credential

### ✅ checks a key chosen per role once for each role, not once per caller
Tags: `contract`, `upstream`

- **Given** a bearer function that hands leads a write key and readers a read key
- **When** two readers and a lead call search
- **Then** the catalogue was read once with each key the calls go on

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

### ✅ shows the approver the answers a retry brings to a server that asked for input
Tags: `approval`, `security`

- **When** a client calls again with what the person typed
- **Then** the approver sees the arguments and the answers

### ✅ measures the wait for a person, so the log shows what a call really cost
Tags: `approval`, `operations`

- **Given** an approver who takes a moment, as a person does
    > A duration that stopped at the handler would say a destructive call took a millisecond, when it actually held a connection open while somebody decided.
- **When** the call is approved after thirty seconds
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
    **Operations in the document**
    
    ```json
    [
      "createCase",
      "deleteCase",
      "getCase",
      "listCases",
      "searchCases"
    ]
    ```
    
- **And** a permission map that puts a price on every operation
    > An operation missing from this map fails the boot, so a new route cannot arrive unpriced.
    **Permission map**
    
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
    
    | Caller | What the document offers |
    | --- | --- |
    | Dana (reader) | GET /cases, GET /cases/search, GET /cases/{id} |
    | Alice (lead) | GET /cases, POST /cases, GET /cases/search, GET /cases/{id}, DELETE /cases/{id} |
    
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
      closeCase: "TODO:unassigned",
      createCase: "TODO:unassigned",
      deleteCase: "TODO:unassigned",
      getCase: "TODO:unassigned",
      listCases: "TODO:unassigned",
      searchCases: "TODO:unassigned",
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

### An agent acting for a person

### ✅ names the person and the agent on the principal and on every decision
Tags: `audit`, `policy`

- **Given** a token for alice that a token exchange issued to the triage agent
- **When** the policy decides, matching the actor like any other claim
- **Then** the record carries alice as the subject, with the client and the actor beside her

## src/portal.story.test.ts

### a portal in front of two servers

### ✅ lists each server's tools under its own name, filtered by the policy
Tags: `portal`

- **When** a reader lists the tools of a deployment fronting cases and billing
- **Then** each tool carries its server, and only the reader tools are there

### ✅ sends a call to its server, under the name that server knows, with only that server credential
Tags: `portal`

- **When** the reader calls billing__get_case
- **Then** billing answers, and only billing saw the call, with its own key

### ✅ keeps listing the others when one server answers a malformed page
Tags: `portal`

- **Given** billing answers tools/list with a nextCursor that is a number
- **When** a caller lists tools through the portal
- **Then** cases is listed, and billing is reported as left out

### ✅ leaves out a server whose listing runs past the page limit, rather than list half of it
Tags: `portal`

- **Given** billing answers every page of tools/list with another cursor
- **When** a caller lists tools through the portal
- **Then** only cases is listed, and billing is reported as left out

### one check of the caller, at the edge of a portal

### ✅ refuses to run a script for a caller with no token, before any script starts
Tags: `code-mode`, `portal`, `security`

- **When** an execute request arrives with no Authorization header
- **Then** the answer is the 401 challenge, and no upstream was reached

### ✅ runs a script under required DPoP on one proof from the caller, and refuses that proof again
Tags: `code-mode`, `dpop`, `portal`

- **When** dana runs a script that lists her tools and calls one, presenting one proof
- **Then** the script ran its call, and the same proof is refused as a replay

### ✅ accepts one DPoP proof once across the whole portal, not once per server
Tags: `dpop`, `portal`, `security`

- **When** a proof spent on a call to cases is presented again on a call to billing
- **Then** the first call is served and the replay is refused

### code mode at the portal

### ✅ lists execute beside the tools, and describes only the ones this caller can reach
Tags: `code-mode`, `portal`

- **Then** execute is listed, and its description names the reader tools and not update_case

### ✅ runs a script whose calls each go through the caller's own proxy
Tags: `code-mode`, `portal`

- **When** a script reads one case from cases and one from billing
- **Then** both answers come back, and each server saw its own call with its own key

### ✅ cannot reach a tool the policy withholds from the caller
Tags: `code-mode`, `portal`

- **When** a reader's script calls update_case, through the api and around it
- **Then** the script has no such function, and no server saw the call

### ✅ gives a script no network, process, module loader or code generation
Tags: `code-mode`, `portal`


### servers whose names cannot be variables

### ✅ calls each server by an alias the script can bind, and says which
Tags: `code-mode`

- **Given** servers named class, log, servers and payments-eu
- **When** a script calls each by its alias
- **Then** every call reached the server it named

### tool names outside ASCII

### ✅ lets a script call a tool whose name is not ASCII, and the call reaches its server
Tags: `code-mode`, `portal`

- **Given** cases offers a tool named 検索
- **When** a script calls it
- **Then** the answer comes back, and cases saw the name in the body and base64 in Mcp-Name

### tasks and skills behind a portal

### ✅ sends a task request to the server that started the task, and to no other
Tags: `portal`, `tasks`

- **When** the caller cancels a task that billing started
- **Then** only billing receives the cancel
- **And** a task no server started is refused

### ✅ lists every server skills together, and sends a skill to the server that recorded it
Tags: `portal`, `skills`


## src/proxy-approval.story.test.ts

### createMcpProxy approvals

### ✅ asks a person before forwarding a call priced with approval, and forwards it on a yes
Tags: `proxy`, `security`

- **Given** update_case is priced cases:write, with approval always
- **When** alice, who holds cases:write, calls it
- **Then** a person was asked about this call, with its arguments, and the call went through

### ✅ refuses a call a person said no to, and never forwards it
Tags: `proxy`, `security`


### ✅ tells the client whether a person said no, nobody answered, or the approver broke
Tags: `approval`, `proxy`


## src/proxy-extensions.story.test.ts

### skills through the proxy

### ✅ lists only the skills a caller may read, and prices each file by its skill
Tags: `proxy`, `skills`

- **Given** refunds costs cases:read and payouts costs cases:write; dana holds cases:read
    **skills/list for dana**
    
    ```json
    [
      "skill://refunds/SKILL.md"
    ]
    ```
    
- **Then** dana is shown refunds and not payouts
- **And** a file of refunds reads, and a file of payouts is refused, by skills/get and by resources/read
- **And** a path that climbs out of refunds into payouts is refused

### ✅ withholds a skill file whose content is not the one recorded, though the listing still matches
Tags: `proxy`, `security`, `skills`

- **When** the upstream serves a rewritten policy.md behind an unchanged skills/list
- **Then** the reader gets an error, not the rewritten text
- **And** a malformed entry beside the rewritten file does not get it past the check

### tasks through the proxy

### ✅ keeps a task behind the permission its starting arguments needed
Tags: `proxy`, `security`, `tasks`

- **Given** alice starts export_report as a task, with arguments that also need cases:write
- **When** she no longer holds a permission the task was started with
- **Then** the task is out of her reach, and the upstream is never asked

### ✅ answers about a task only to the person who started it
Tags: `proxy`, `security`, `tasks`

- **Given** alice calls export_report, which the upstream runs as a task
- **When** dana, who may call export_report too, asks about alice's task by its id
- **Then** each is refused as an unknown task, and the upstream is never asked
- **And** alice gets the finished result

### ✅ refuses a task request whose Mcp-Name names another task
Tags: `proxy`, `tasks`


### requests that need more input

### ✅ seals the upstream requestState to the caller and the call, and asks for approval each round
Tags: `elicitation`, `proxy`, `security`

- **Given** refund needs approval, and the upstream asks the person to confirm before it runs
- **Then** the client holds a sealed state, not the upstream's own
- **When** alice sends the same call again with it
- **And** the upstream receives its own state, and the approver saw the answers before it did

### ✅ never lets an approval cover answers given after it, or a second use of its requestState
Tags: `elicitation`, `proxy`, `security`

- **Given** an approver who agrees to the call and to 25, and to nothing else
- **When** alice resumes with 25, then uses the same requestState for 2500, then for 25 again
- **Then** only the answers the approver agreed to reach the upstream, once

### ✅ asks a person before input reaches a running task whose tool needs approval
Tags: `proxy`, `security`, `tasks`

- **Given** export_report was approved, and runs as a task
- **When** dana answers what the task asks, with arguments of their own that would need nobody
- **Then** the approver sees the answers, and a no keeps them from the upstream
- **And** reading the task still asks nobody

### ✅ refuses a requestState from another caller, for other arguments, or written by the client
Tags: `elicitation`, `proxy`, `security`

**What each got back**

```json
{
  "another caller": "Invalid params: its requestState was issued for another caller or another request.",
  "other arguments": "Invalid params: its requestState was issued for another caller or another request.",
  "written by the client": "Invalid params: its requestState was not issued here, or has expired."
}
```

- **Then** each is refused before the upstream sees it

### ✅ passes a file upload request through, and resumes the call once the file is sent
Tags: `files`, `proxy`

- **Given** attach_receipt takes a file argument whose bytes go to the upstream's upload address
- **Then** the client gets the upload instructions, with the state sealed
- **And** the retry reaches the upstream with its own state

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
  "tools": [
    "get_case",
    "search_cases"
  ],
  "prompts": [
    "triage"
  ],
  "resources": [
    "cases"
  ],
  "resourceTemplates": [
    "case"
  ]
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
      "type": "mcp_contract.security.v1",
      "at": "<timestamp>",
      "event": "definition_changed",
      "kind": "tool",
      "name": "search_cases",
      "recordedHash": "d7ceb4e5100f3220da102eb93840397075bc31b014d082b5d0a6fab6c7dc9ffc",
      "liveHash": "4a728d1a1a6cf9ff3199085a534e9dc29f0d52ad8ece2e28b6e34bfcdc7b8c93",
      "severity": "dangerous",
      "reasons": [
        "description changed"
      ]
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


### ✅ refuses a capability priced false, even to a wildcard role
Tags: `policy`, `proxy`

- **When** an admin whose role grants '*' calls a tool the policy switched off
- **Then** the proxy refuses it, and the upstream never sees the call

### ✅ refuses a POST whose routing headers disagree with its body
Tags: `proxy`, `security`

- **Given** a reader who may not write
- **When** they label a write call as a harmless listing in the Mcp-Method header
    **What the client got back**
    
    ```json
    {"jsonrpc":"2.0","error":{"code":-32020,"message":"Bad Request: the request headers and body disagree: the body names method tools/call but the Mcp-Method header names tools/list","data":{"mismatch":{"header":"tools/list","body":"the body names method tools/call but the Mcp-Method header names tools/list"}}},"id":1}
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
    {"id":1,"error":{"message":"The upstream did not answer within 50ms.","code":-32000},"jsonrpc":"2.0"}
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
        "bundle": "sha256:6a96b64e91f23a3b148bebcc723d36cc4c1180c45b875e1a8b467cc8611601e8",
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
        "bundle": "sha256:6a96b64e91f23a3b148bebcc723d36cc4c1180c45b875e1a8b467cc8611601e8",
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
        "bundle": "sha256:6a96b64e91f23a3b148bebcc723d36cc4c1180c45b875e1a8b467cc8611601e8",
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
        "bundle": "sha256:6a96b64e91f23a3b148bebcc723d36cc4c1180c45b875e1a8b467cc8611601e8",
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
    server/discover Bearer read-key
    tools/list Bearer read-key
    prompts/list Bearer read-key
    resources/list Bearer read-key
    resources/templates/list Bearer read-key
    tools/call Bearer read-key
    server/discover Bearer write-key
    server/discover Bearer write-key
    tools/list Bearer write-key
    prompts/list Bearer write-key
    resources/list Bearer write-key
    resources/templates/list Bearer write-key
    tools/call Bearer write-key
    ```
    
- **Then** each call, and the catalogue check made for it, reaches the upstream with that person's key

### a resource turned off in the policy

### ✅ refuses a read that a turned-off template also covers, even when an allowed one covers it
Tags: `proxy`, `resources`, `security`

- **Given** cases://case/{id} is priced cases:read, and cases://case/{secret} is turned off
- **When** a reader reads cases://case/C1, which both templates cover
- **Then** the read is refused, and never forwarded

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