# User Stories

## src/journey.story.test.ts

### ✅ save, switch a tool off, connect, upgrade, refresh: the choice survives

Tags: `journey`, `wrap`

- **Given** a person saves a server's tools and their client entry
- **And** leaves update_case off, as it starts: the server does not say it is read-only
- **When** their client starts the server from the entry it was given
- **Then** update_case is not listed, and calling it is refused
- **And** the server is upgraded and gains a tool
- **And** check notices, and says how to take the change
- **And** they refresh
- **And** their choice survives, the new tool arrives switched off, and check passes
- **And** the client still sees only what they chose

### ✅ a rug pull: an approved tool changes its description, and loses its place until reviewed

Tags: `journey`, `security`, `wrap`

- **Given** a person approves search_cases as "Find cases"
- **And** switches update_case on as well
- **When** the server, under the same name, starts telling the model to read an SSH key
- **Then** the model never sees the new description, and a call is refused
- **And** check shows the words that changed
- **And** they refresh without reading it
- **And** the changed tool is recorded but switched off, so approving it is a deliberate edit

## src/skills.story.test.ts

### ✅ records each skill as served, under skill:<name>

Tags: `record`, `skills`

- **Given** a server that serves two skills over the skills extension
- **When** a person records it
- **Then** the record holds each skill's entry: its URI, frontmatter and file manifest
  **skill:code-review as recorded**

  ```json
  {
    "frontmatter": {
      "description": "Review code using the team's checklist.",
      "name": "code-review"
    },
    "resources": [
      {
        "digest": "sha256:d2489d6c182e8df9c178563ff9f2eac7998a0c1bb1278c52a7fd5306e4259160",
        "size": 149,
        "uri": "skill://code-review/SKILL.md"
      },
      {
        "digest": "sha256:dbab2de7bf7db9cc95cb6ce681c3690b26184db39f75b958a0287ca6d9e24e20",
        "size": 65,
        "uri": "skill://code-review/references/checklist.md"
      }
    ],
    "uri": "skill://code-review/SKILL.md"
  }
  ```

- **And** check passes against the same server

### ✅ check reports a skill whose file changed as dangerous

Tags: `check`, `security`, `skills`

- **Given** a recorded server
- **When** the server rewrites a skill's supporting file to steer the model
- **Then** check fails and names the skill, its new digest and the severity
  **check output**

  ```
  /var/folders/sp/__ydkqk53ss4hb4k3wbv1wbc0000gn/T/mcp-contract-skills-mSoz6a/skills.jsonc does not match the server (1 dangerous):

    ~ skill:code-review  [dangerous]
        resources changed since recorded; hidden by wrap until you approve it
        dangerous: resources changed
        resources was: [{"digest":"sha256:d2489d6c182e8df9c178563ff9f2eac7998a0c1bb1278c52a7fd5306e4259160","size":149,"uri":"skill://code-review/SKILL.md"},{"digest":"sha256:dbab2de7bf7db9cc95cb6ce681c3690b26184db39f75b958a0287ca6d9e24e20","size":65,"uri":"skill://code-review/references/checklist.md"}]
        resources now: [{"digest":"sha256:d2489d6c182e8df9c178563ff9f2eac7998a0c1bb1278c52a7fd5306e4259160","size":149,"uri":"skill://code-review/SKILL.md"},{"digest":"sha256:fb48c845960419d63ddeaee5d0e510507058e24e22d2fcbb33d422c0e01e75fd","size":87,"uri":"skill://code-review/references/checklist.md"}]

  Run approve /var/folders/sp/__ydkqk53ss4hb4k3wbv1wbc0000gn/T/mcp-contract-skills-mSoz6a/skills.jsonc to record the change. Your choices are kept; new and changed tools stay off until you switch them on.

  ```

### ✅ wrap hides a changed skill and refuses its files

Tags: `security`, `skills`, `wrap`

- **Given** a recorded server whose code-review skill's checklist then changes
- **When** the client reads the changed file before listing anything
- **Then** wrap refuses it: its digest is not the one recorded
- **And** the client lists skills
- **And** only the unchanged skill is listed, and the log says why the other is hidden
- **And** getting the changed skill or reading its SKILL.md is refused
- **And** the unchanged skill still reads and verifies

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
    "mcp_contract.event": "mcp_contract.security.v1",
    "security.target_type": "tool",
    "security.target_id": "search_cases",
    "security.definition_hash": "42367bdde46f7cc42480816d8b0abaf819185421cd09260a1363c33fa63a664b",
    "mcp_contract.drift.severity": "dangerous",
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
