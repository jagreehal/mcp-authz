import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import type { ParsedJson } from 'mcp-contract';
import { z } from 'zod';
import type { Authenticate } from './authenticate';
import type { Handler } from './portal';
import { answerOf, forwarded, MESSAGE, parsed, SEPARATOR, splitWire } from './portal-wire';
import type { Edge } from './portal-wire';

/**
 * Code mode: one `execute` tool, and the model scripts the rest.
 *
 * The risk is that permission to run a script becomes permission to call
 * whatever the script can name. Here it cannot: each call a script makes goes
 * back through the portal with the caller's own token, so it is priced,
 * approved and audited as the call it is. The script itself runs with nothing:
 *
 * - in a separate `node --permission` process, so no files, no child
 *   processes, no workers, and killed at its deadline;
 * - in a `vm` context with no `fetch`, `process`, `require` or timers, and code
 *   generation from strings switched off;
 * - joined to the host only by a function that takes and returns strings, called
 *   from closures inside the context. No host object enters it, so the usual
 *   way out of a `vm` (reaching the host's `Function` through one) has nothing
 *   to start from.
 *
 * That is isolation at the level of V8 and the Node permission model, not of the
 * OS. For a kernel boundary, run the deployment itself in a container without a
 * network.
 */

export type CodeModeOptions = {
  /** Wall-clock limit for one script, calls included. Defaults to 10 s. */
  timeoutMs?: number;
  /** Most calls one script may make. Defaults to 50. */
  maxCalls?: number;
};

/** The script's whole world: its servers' tools, and `log`. Runs inside the sandbox process. */
const SETUP = `(send) => {
  const pending = new Map();
  let next = 0;
  const post = (message) => send(JSON.stringify(message));
  return {
    resolve(text) {
      const answer = JSON.parse(text);
      const waiting = pending.get(answer.id);
      pending.delete(answer.id);
      if (waiting) answer.ok ? waiting.resolve(answer.value) : waiting.reject(new Error(answer.error));
    },
    run(script, toolsText) {
      const servers = {};
      for (const [server, tools] of Object.entries(JSON.parse(toolsText))) {
        const api = {};
        for (const tool of tools) {
          api[tool] = (args) => new Promise((resolve, reject) => {
            const id = next++;
            pending.set(id, { resolve, reject });
            post({ type: 'call', id, server, tool, args: args === undefined ? {} : args });
          });
        }
        servers[server] = Object.freeze(api);
      }
      const log = (...parts) => post({ type: 'log', text: parts.map((part) => typeof part === 'string' ? part : JSON.stringify(part)).join(' ') });
      Promise.resolve()
        .then(() => script(Object.freeze(servers), log))
        .then(
          (value) => post({ type: 'done', value: value === undefined ? null : value }),
          (error) => post({ type: 'error', message: String(error && error.message ? error.message : error) }),
        );
    },
  };
}`;

/** The sandbox process: reads the script and the tools on its first line, then answers to calls. */
const RUNNER = `
import vm from 'node:vm';
import { createInterface } from 'node:readline';
const lines = createInterface({ input: process.stdin });
let api;
lines.on('line', (line) => {
  if (api !== undefined) return api.resolve(line);
  const { script, tools, setup } = JSON.parse(line);
  const context = vm.createContext(Object.create(null), { codeGeneration: { strings: false, wasm: false } });
  // Strings only cross: a host object inside the context would be a way out of it.
  const send = (text) => { if (typeof text === 'string') process.stdout.write(text + '\\n'); };
  api = new vm.Script(setup).runInContext(context)(send);
  try {
    api.run(new vm.Script(script).runInContext(context), JSON.stringify(tools));
  } catch (error) {
    process.stdout.write(JSON.stringify({ type: 'error', message: String(error && error.message) }) + '\\n');
  }
});
`;

const OUTBOUND = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('call'),
    id: z.number(),
    server: z.string(),
    tool: z.string(),
    args: z.custom<ParsedJson>(),
  }),
  z.object({ type: z.literal('log'), text: z.string() }),
  z.object({ type: z.literal('done'), value: z.custom<ParsedJson>() }),
  z.object({ type: z.literal('error'), message: z.string() }),
]);

type Outbound = z.infer<typeof OUTBOUND>;

/** One line from the sandbox, read as plain JSON: verbatim numbers would not be the numbers the schema checks. */
function outbound(line: string): Outbound | undefined {
  try {
    return OUTBOUND.safeParse(JSON.parse(line)).data;
  } catch {
    return undefined;
  }
}

/** What one script came to. */
export type ScriptOutcome =
  { ok: true; value: ParsedJson; logs: Array<string> } | { ok: false; error: string; logs: Array<string> };

/** Calls one tool for the script: `server`, `tool`, its arguments. Resolves the value or rejects with why. */
export type ToolCaller = (server: string, tool: string, args: ParsedJson) => Promise<ParsedJson>;

function identifier(name: string): boolean {
  return /^[A-Za-z_$][\w$]*$/u.test(name);
}

/** Names a script cannot bind: JavaScript's reserved words, and the wrapper's own `servers` and `log`. */
const UNBINDABLE = new Set([
  ...'break case catch class const continue debugger default delete do else enum export extends false finally for function if import in instanceof new null return super switch this throw true try typeof var void while with'.split(
    ' ',
  ),
  ...'yield let static implements interface package private protected public await arguments eval undefined NaN Infinity'.split(
    ' ',
  ),
  'servers',
  'log',
]);

/**
 * The name a script calls each server by: its own name when it can be a
 * variable, otherwise that name with `-` as `_` and `_` added until it is
 * free (`class` is `class_`). Sorted first, so the description a model reads
 * and the script it writes agree.
 */
export function aliasesOf(servers: Iterable<string>): Map<string, string> {
  const aliases = new Map<string, string>();
  const taken = new Set<string>();

  for (const server of [...new Set(servers)].toSorted()) {
    const base = server.replaceAll('-', '_');
    let alias = identifier(base) ? base : `_${base}`;

    while (UNBINDABLE.has(alias) || taken.has(alias)) {
      alias += '_';
    }

    taken.add(alias);
    aliases.set(server, alias);
  }

  return aliases;
}

/** The script as a function of its servers and `log`, with each server in scope by its alias. */
function wrap(code: string, servers: ReadonlyArray<string>): string {
  const bindings = [...aliasesOf(servers)].map(([server, alias]) => `${JSON.stringify(server)}: ${alias}`);

  return `(async (servers, log) => { const { ${bindings.join(', ')} } = servers;\n${code}\n})`;
}

type Run = {
  tools: Readonly<Record<string, ReadonlyArray<string>>>;
  call: ToolCaller;
  options: CodeModeOptions;
};

/** Runs one script in a fresh sandbox process. */
export async function runScript(code: string, run: Run): Promise<ScriptOutcome> {
  const { timeoutMs = 10_000, maxCalls = 50 } = run.options;

  const child = spawn(process.execPath, ['--permission', '--input-type=module', '-e', RUNNER], {
    stdio: ['pipe', 'pipe', 'ignore'],
  });

  const logs: Array<string> = [];
  let calls = 0;

  const outcome = new Promise<ScriptOutcome>((resolve) => {
    const finish = (result: ScriptOutcome): void => {
      clearTimeout(deadline);
      child.kill();
      resolve(result);
    };

    const deadline = setTimeout(
      () => finish({ ok: false, error: `The script ran past ${timeoutMs} ms.`, logs }),
      timeoutMs,
    );

    child.on('exit', () =>
      finish({ ok: false, error: 'The sandbox exited before the script finished.', logs }),
    );
    createInterface({ input: child.stdout }).on('line', (line) => {
      const message = outbound(line);

      if (message === undefined) {
        return;
      }

      const settled = settle(message, logs);

      if (settled !== undefined) {
        finish(settled);

        return;
      }

      if (message.type === 'call') {
        calls += 1;
        void (calls > maxCalls
          ? reply(child.stdin, message.id, {
              ok: false,
              error: `A script may make at most ${maxCalls} calls.`,
            })
          : answer(child.stdin, message, run));
      }
    });
  });

  child.stdin.write(
    `${JSON.stringify({ script: wrap(code, Object.keys(run.tools)), tools: run.tools, setup: SETUP })}\n`,
  );

  return outcome;
}

/** A finished script's outcome, or nothing while it runs. */
function settle(message: Outbound, logs: Array<string>): ScriptOutcome | undefined {
  switch (message.type) {
    case 'log': {
      logs.push(message.text);

      return undefined;
    }

    case 'done': {
      return { ok: true, value: message.value, logs };
    }

    case 'error': {
      return { ok: false, error: message.message, logs };
    }

    case 'call': {
      return undefined;
    }
  }
}

type Reply = { ok: true; value: ParsedJson } | { ok: false; error: string };

function reply(stdin: NodeJS.WritableStream, id: number, body: Reply): void {
  stdin.write(`${JSON.stringify({ id, ...body })}\n`);
}

/** One call a script made, made for it, if it names a tool the caller can reach. */
async function answer(
  stdin: NodeJS.WritableStream,
  message: Extract<Outbound, { type: 'call' }>,
  run: Run,
): Promise<void> {
  if (!(run.tools[message.server] ?? []).includes(message.tool)) {
    reply(stdin, message.id, {
      ok: false,
      error: `${message.server}.${message.tool} is not a tool this caller can reach.`,
    });

    return;
  }

  try {
    reply(stdin, message.id, { ok: true, value: await run.call(message.server, message.tool, message.args) });
  } catch (error) {
    reply(stdin, message.id, { ok: false, error: error instanceof Error ? error.message : String(error) });
  }
}

/* ---- At the portal ---- */

const REQUEST = z
  .object({ method: z.string(), params: z.object({ name: z.string().optional() }).loose().optional() })
  .loose();

const TOOLS_RESULT = z
  .object({ tools: z.array(z.object({ name: z.string(), description: z.string().optional() }).loose()) })
  .loose();

const CALL_RESULT = z
  .object({
    isError: z.boolean().optional(),
    structuredContent: z.custom<ParsedJson>().optional(),
    content: z.array(z.object({ type: z.string(), text: z.string().optional() }).loose()).optional(),
  })
  .loose();

const CODE = z.object({ code: z.string().min(1) });

export const EXECUTE = 'execute';

type Listed = Array<{ name: string; description?: string }>;

/** The tools this caller can see, as the portal lists them for them; or, when it will not, why. */
async function toolsFor(
  portal: Handler,
  listing: Request,
): Promise<Listed | { refusal: Response } | { error: string }> {
  const response = await portal(listing);

  // A refusal (401, 403) is the caller's answer as it stands, status and challenge included.
  if (!response.ok) {
    return { refusal: response };
  }

  const answer = await answerOf(response);

  return TOOLS_RESULT.safeParse(answer.result).data?.tools ?? { error: answer.error ?? 'no list came back' };
}

/** The tools by server: `cases__get_case` is `get_case` on `cases`. */
function byServer(tools: ReadonlyArray<{ name: string }>): Run['tools'] {
  const grouped = new Map<string, Array<string>>();

  for (const tool of tools) {
    const { server, name } = splitWire(tool.name);

    if (server !== '') {
      grouped.set(server, [...(grouped.get(server) ?? []), name]);
    }
  }

  return Object.fromEntries(grouped);
}

/** The value a tool call gives a script: its structured content, or its text. */
/** Results that are not the tool's answer yet: a script has no one to ask and nothing to poll with. */
const NOT_YET = z.object({ resultType: z.enum(['task', 'input_required', 'upload_required']) });

function valueOf(result: ParsedJson | undefined): ParsedJson {
  const pending = NOT_YET.safeParse(result).data;

  if (pending !== undefined) {
    throw new Error(
      pending.resultType === 'task'
        ? 'The tool started a task. Call it directly to follow the task.'
        : 'The tool needs input from the person. Call it directly to answer.',
    );
  }

  const parsed = CALL_RESULT.safeParse(result).data;

  const text = (parsed?.content ?? [])
    .flatMap((item) => (item.text === undefined ? [] : [item.text]))
    .join('\n');

  if (parsed?.isError === true) {
    throw new Error(text === '' ? 'The tool failed.' : text);
  }

  return parsed?.structuredContent ?? text;
}

function describeExecute(tools: ReadonlyArray<{ name: string; description?: string }>): string {
  const aliases = aliasesOf(tools.map((tool) => splitWire(tool.name).server));

  const lines = tools.map((tool) => {
    const { server, name } = splitWire(tool.name);
    const property = identifier(name) ? `.${name}` : `[${JSON.stringify(name)}]`;
    const call = `${aliases.get(server) ?? ''}${property}(args)`;

    return `- await ${call}${tool.description === undefined ? '' : `: ${tool.description}`}`;
  });

  return [
    'Run JavaScript that calls these tools and returns a value. Each call is checked and recorded as if made directly.',
    'No network, files or timers; log(...) is collected and returned.',
    '',
    ...lines,
  ].join('\n');
}

const EXECUTE_SCHEMA = {
  type: 'object',
  properties: { code: { type: 'string', description: 'The body of an async function. Return the answer.' } },
  required: ['code'],
};

async function listWithExecute(
  portal: Handler,
  request: Request,
  message: Record<string, ParsedJson>,
): Promise<Response> {
  const response = await portal(
    new Request(request.url, { method: 'POST', headers: request.headers, body: JSON.stringify(message) }),
  );

  const { result } = await answerOf(response.clone());
  const listed = TOOLS_RESULT.safeParse(result).data;

  if (listed === undefined) {
    return response;
  }

  const execute = {
    name: EXECUTE,
    title: 'Run a script over these tools',
    description: describeExecute(listed.tools),
    inputSchema: EXECUTE_SCHEMA,
  };

  return Response.json(
    {
      jsonrpc: '2.0',
      id: message['id'] ?? null,
      result: { ...MESSAGE.parse(result), tools: [...listed.tools, execute] },
    },
    { headers: { 'Cache-Control': 'private, no-store' } },
  );
}

/** The portal, the check every incoming request gets, and the limits its scripts run under. */
type CodeMode = { portal: Handler; authenticate: Authenticate; options: CodeModeOptions };

async function execute(
  mode: CodeMode,
  request: Request,
  message: Record<string, ParsedJson>,
): Promise<Response> {
  const params = MESSAGE.parse(message['params'] ?? {});
  const code = CODE.safeParse(params['arguments']).data?.code;
  const id = message['id'] ?? null;

  if (code === undefined) {
    return Response.json({
      jsonrpc: '2.0',
      id,
      error: { code: -32_602, message: 'execute takes { code: string }.' },
    });
  }

  const { portal, authenticate, options } = mode;
  // Who is calling, settled before anything runs: an unauthenticated script never starts.
  const auth = await authenticate(request);

  if (auth instanceof Response) {
    return auth;
  }

  const edge: Edge = { request, auth };
  const meta = params['_meta'];

  // Each request the script makes carries the execute request's `_meta`, as made in its place.
  const call = (method: string, callParams: Record<string, ParsedJson>, name?: string) =>
    forwarded(
      edge,
      {
        jsonrpc: '2.0',
        id: 1,
        method,
        params: meta === undefined ? callParams : { ...callParams, _meta: meta },
      },
      name,
    );

  const listed = await toolsFor(portal, call('tools/list', {}));

  if ('refusal' in listed) {
    return listed.refusal;
  }

  if ('error' in listed) {
    return Response.json({
      jsonrpc: '2.0',
      id,
      error: { code: -32_603, message: `Your tools could not be listed: ${listed.error}.` },
    });
  }

  const outcome = await runScript(code, {
    tools: byServer(listed),
    options,
    call: async (server, tool, args) => {
      const name = `${server}${SEPARATOR}${tool}`;

      const answer = await answerOf(await portal(call('tools/call', { name, arguments: args }, name)));

      if (answer.error !== undefined) {
        throw new Error(answer.error);
      }

      return valueOf(answer.result);
    },
  });

  const logs = outcome.logs.length > 0 ? [{ type: 'text', text: `log:\n${outcome.logs.join('\n')}` }] : [];

  const result = outcome.ok
    ? { content: [{ type: 'text', text: JSON.stringify(outcome.value) }, ...logs] }
    : { isError: true, content: [{ type: 'text', text: outcome.error }, ...logs] };

  return Response.json({ jsonrpc: '2.0', id, result: { resultType: 'complete', ...result } });
}

/**
 * The portal, plus an `execute` tool whose scripts call the caller's tools as
 * the caller. Everything else passes to the portal untouched.
 *
 * `authenticate` is the portal's own check (`authenticatorFor`): an `execute`
 * request is checked with it once, before any script starts, and each call
 * the script makes is vouched for as that caller.
 */
export function withCodeMode(
  portal: Handler,
  authenticate: Authenticate,
  options: CodeModeOptions = {},
): Handler {
  return async (request) => {
    if (request.method !== 'POST') {
      return portal(request);
    }

    const text = await request.clone().text();
    const message = MESSAGE.safeParse(parsed(text)).data;
    const named = REQUEST.safeParse(message).data;

    if (message === undefined || named === undefined) {
      return portal(request);
    }

    if (named.method === 'tools/list') {
      return listWithExecute(portal, request, message);
    }

    return named.method === 'tools/call' && named.params?.name === EXECUTE
      ? execute({ portal, authenticate, options }, request, message)
      : portal(request);
  };
}
