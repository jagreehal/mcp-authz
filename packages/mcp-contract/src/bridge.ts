import { createInterface } from 'node:readline';
import { deserializeMessage, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import type { JSONRPCMessage } from '@modelcontextprotocol/client';

/**
 * A stdio MCP server that is a remote one: each line on stdin goes to the URL,
 * each message back comes out as a line. `wrap`, `record` and `check` start
 * it as they would any server, so a remote server gets the same record, the
 * same checks and the same hiding at runtime.
 *
 * Header values name environment variables as `${NAME}`, read here, so a
 * token stays in the environment and out of the config.
 *
 * Usage: node bridge.js <url> [headers as JSON]
 */

const [url = '', templates = '{}'] = process.argv.slice(2);

function headersFrom(json: string, env: NodeJS.ProcessEnv): Record<string, string> {
  const parsed: unknown = JSON.parse(json);
  const entries = parsed instanceof Object && !Array.isArray(parsed) ? Object.entries(parsed) : [];

  return Object.fromEntries(
    entries.map(([name, value]) => [
      name,
      String(value).replaceAll(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}/gu, (_, variable: string) => {
        const set = env[variable];

        if (set === undefined || set === '') {
          throw new Error(`header ${name} needs ${variable}, which is not set`);
        }

        return set;
      }),
    ]),
  );
}

function fail(message: string): never {
  process.stderr.write(`mcp-contract bridge: ${message}\n`);
  process.exit(1);
}

let headers: Record<string, string> = {};

try {
  headers = headersFrom(templates, process.env);
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}

/**
 * Each line the client wrote, keyed by the body the SDK would send for it. The
 * request carries the line itself, so a number past 2^53 reaches the server
 * with the digits the client wrote rather than the nearest double.
 */
const written = new Map<RequestInit['body'], Array<string>>();

function asWritten(init: RequestInit | undefined): RequestInit | undefined {
  const key = init?.body;
  const queue = written.get(key);
  const line = queue?.shift();

  if (queue?.length === 0) {
    written.delete(key);
  }

  return line === undefined ? init : { ...init, body: line };
}

/**
 * Each response as the server sent it, keyed by its id, so the client gets the
 * server's digits too. JSON leaves a raw newline only between tokens, so a
 * message keeps its meaning on one line.
 */
const received = new Map<string, string>();

function remember(text: string): void {
  try {
    const message = deserializeMessage(text);

    if ('id' in message && ('result' in message || 'error' in message)) {
      received.set(JSON.stringify(message.id), text.replaceAll(/\r?\n/gu, ''));
    }
  } catch {
    // A batch or something else the SDK reports for itself.
  }
}

/** Remembers each SSE event's data as the bytes pass, before the SDK reads them. */
function rememberEvents(): TransformStream<Uint8Array, Uint8Array> {
  const decoder = new TextDecoder();
  let buffered = '';

  return new TransformStream({
    transform(chunk, controller) {
      const events = (buffered + decoder.decode(chunk, { stream: true })).split(/\r?\n\r?\n/u);

      buffered = events.pop() ?? '';

      for (const event of events) {
        remember(
          event
            .split(/\r?\n/u)
            .filter((field) => field.startsWith('data:'))
            .map((field) => field.slice(5).replace(/^ /u, ''))
            .join('\n'),
        );
      }

      controller.enqueue(chunk);
    },
  });
}

async function exactFetch(input: string | URL, init?: RequestInit): Promise<Response> {
  const response = await fetch(input, asWritten(init));
  const type = response.headers.get('content-type') ?? '';

  if (type.includes('application/json') && response.body !== null) {
    const text = await response.text();

    remember(text);

    return new Response(text, response);
  }

  if (type.includes('text/event-stream') && response.body !== null) {
    return new Response(response.body.pipeThrough(rememberEvents()), response);
  }

  return response;
}

const transport = new StreamableHTTPClientTransport(new URL(url), {
  requestInit: { headers },
  fetch: exactFetch,
});

/** The id of the client's initialize request: only its answer settles the protocol version. */
let initializeId: string | undefined;

// The SDK's transports take one handler each, as properties.
Object.assign(transport, {
  onmessage: (message: JSONRPCMessage) => {
    const id = 'id' in message && !('method' in message) ? JSON.stringify(message.id) : undefined;
    const sent = id === undefined ? undefined : received.get(id);

    if (id !== undefined) {
      received.delete(id);
    }

    // The version both sides settled on goes on every later request, as a client's would.
    if (id === initializeId && 'result' in message && 'protocolVersion' in message.result) {
      transport.setProtocolVersion(String(message.result.protocolVersion));
    }

    process.stdout.write(`${sent ?? JSON.stringify(message)}\n`);
  },
  onerror: (error: Error) => process.stderr.write(`mcp-contract bridge: ${error.message}\n`),
});

await transport.start();

const lines = createInterface({ input: process.stdin });

const HANDSHAKE = new Set(['initialize', 'notifications/initialized']);

// The handshake goes in order, initialize and then the initialized
// notification, and the client's other requests and notifications wait for it
// to finish. That wait is one fixed barrier: once it opens, each message goes
// as it arrives, so a cancellation never waits behind a slow tool's answer,
// even one asked for during the handshake. A response to the server's own
// request (a ping during initialize) goes at once, since the server may hold
// the handshake until it has one.
let open = (): void => {};

const opened = new Promise<void>((resolve) => {
  open = resolve;
});

let handshake = Promise.resolve();
let first = true;
const inFlight = new Set<Promise<void>>();

function send(message: JSONRPCMessage): Promise<void> {
  return transport.send(message).then(
    () => {
      if ('method' in message && message.method === 'notifications/initialized') {
        open();
      }
    },
    (error: unknown) => {
      fail(`${url} answered with an error: ${error instanceof Error ? error.message : String(error)}`);
    },
  );
}

lines.on('line', (line) => {
  let parsed: JSONRPCMessage;

  try {
    parsed = deserializeMessage(line);
  } catch {
    process.stderr.write(`mcp-contract bridge: skipped a line that is not a JSON-RPC message\n`);

    return;
  }

  const method = 'method' in parsed ? parsed.method : undefined;
  const key = JSON.stringify(parsed);

  written.set(key, [...(written.get(key) ?? []), line]);

  // A session that does not start with initialize has no handshake to wait for.
  if (method === 'initialize' && 'id' in parsed) {
    initializeId = JSON.stringify(parsed.id);
  } else if (first) {
    open();
  }

  first = false;

  const sent = route(method, parsed);

  inFlight.add(sent);
  void sent.finally(() => inFlight.delete(sent));
});

function route(method: string | undefined, message: JSONRPCMessage): Promise<void> {
  if (method === undefined) {
    return send(message);
  }

  if (HANDSHAKE.has(method)) {
    handshake = handshake.then(() => send(message));

    return handshake;
  }

  return opened.then(() => send(message));
}

lines.on('close', () => {
  // A client that leaves mid-handshake still gets what it queued sent.
  open();
  void Promise.allSettled([handshake, ...inFlight])
    .then(() => transport.close())
    .then(() => process.exit(0));
});
