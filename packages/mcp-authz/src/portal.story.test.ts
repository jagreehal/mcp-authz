import { createMcpHandler } from '@modelcontextprotocol/server';
import { story } from 'executable-stories-vitest';
import { describe, expect, it } from 'vitest';
import type { Definition } from 'mcp-contract';
import { z } from 'zod';
import { aliasesOf, runScript, withCodeMode } from './code-mode';
import type { CodeModeOptions } from './code-mode';
import { compileOrThrow } from './compile';
import { defineConfig, env, fromConfig } from './config';
import type { DeploymentConfig } from './config';
import { definePolicy } from './policy';
import { createPortal } from './portal';
import type { Handler } from './portal';
import type { PolicySpec } from './policy';
import { newKey, proof } from './__tests__/dpop-proof';
import type { Json } from './__tests__/proxy-fixture';
import {
  caseTrackerServer,
  connect,
  firstText,
  ISSUER,
  messageOf,
  names,
  PROXY,
  recorded,
  rpc,
  stubIssuer,
  token,
  useProxyFixture,
} from './__tests__/proxy-fixture';

useProxyFixture();

const SPEC: PolicySpec = {
  roles: { reader: ['cases:read'], lead: ['cases:read', 'cases:write'] },
  rules: [
    { id: 'dana', match: { email: 'dana@acme.com' }, role: 'reader' },
    { id: 'alice', match: { email: 'alice@acme.com' }, role: 'lead' },
  ],
  servers: {
    cases: {
      tools: { search_cases: 'cases:read', get_case: 'cases:read', update_case: 'cases:write' },
      prompts: { triage: 'cases:read' },
      resources: { cases: 'cases:read' },
    },
    billing: { tools: { get_case: 'cases:read', update_case: 'cases:write' } },
  },
};

const CASES = 'https://cases.vendor.com/mcp';
const BILLING = 'https://billing.vendor.com/mcp';

const CONFIG = defineConfig({
  url: PROXY.href,
  login: { provider: 'oidc', issuer: ISSUER },
  servers: {
    cases: { url: CASES, bearer: env('CASES_TOKEN') },
    billing: { url: BILLING, bearer: env('BILLING_TOKEN') },
  },
  audit: 'off',
});

/** The deployment, with code mode or DPoP when asked for. */
function configFor(options: { codeMode?: CodeModeOptions; dpop?: boolean }): DeploymentConfig {
  const config: DeploymentConfig =
    options.dpop === true ? { ...CONFIG, login: { ...CONFIG.login, dpop: 'required' } } : CONFIG;

  return options.codeMode === undefined ? config : { ...config, codeMode: options.codeMode };
}

/** A tools/call as dana, holding a token bound to `key` and presenting `dpopProof`. */
async function boundCall(
  name: string,
  args: Record<string, Json>,
  bound: { bearer: string; dpopProof: string },
) {
  return rpc(
    'tools/call',
    { name, arguments: args },
    { name, headers: { Authorization: `DPoP ${bound.bearer}`, DPoP: bound.dpopProof } },
  );
}

/** Billing records the same tools as the case tracker, and no resources. */
function billingContract(): Record<string, Definition> {
  return Object.fromEntries(Object.entries(recorded()).filter(([label]) => !label.startsWith('resource:')));
}

async function portal(options: { down?: string; codeMode?: CodeModeOptions; dpop?: boolean } = {}) {
  stubIssuer();
  const upstream = createMcpHandler(() => caseTrackerServer({ extraTool: true }), { legacy: 'stateless' });
  const seen: Array<string> = [];

  const compiled = await compileOrThrow({
    policy: definePolicy(SPEC),
    contracts: { cases: recorded(), billing: billingContract() },
  });

  const handler = await fromConfig({
    config: configFor(options),
    compiled,
    env: { CASES_TOKEN: 'cases-key', BILLING_TOKEN: 'billing-key' },
    upstreamFetch: async (input, init) => {
      const request = new Request(input, init);

      if (request.url === options.down) {
        throw new Error('connection refused');
      }

      seen.push(
        `${new URL(request.url).hostname} ${request.headers.get('authorization')} ${request.headers.get('mcp-name') ?? ''}`,
      );

      return upstream.fetch(request);
    },
  });

  return { handler, seen };
}

/** A server that answers every request with this one result. */
const answering = (result: Json) => async () => Response.json({ jsonrpc: '2.0', id: 1, result });

describe('a portal in front of two servers', () => {
  it("lists each server's tools under its own name, filtered by the policy", async ({ task }) => {
    story.init(task, { tags: ['portal'], covers: ['src/portal.ts', 'src/config.ts'] });
    const { handler } = await portal();

    story.when('a reader lists the tools of a deployment fronting cases and billing');
    const client = await connect(handler, await token('dana@acme.com'));
    const tools = names((await client.listTools()).tools);

    story.then('each tool carries its server, and only the reader tools are there');
    expect(tools).toEqual(['billing__get_case', 'cases__get_case', 'cases__search_cases']);
    await client.close();
  });

  it('sends a call to its server, under the name that server knows, with only that server credential', async ({
    task,
  }) => {
    story.init(task, { tags: ['portal'], covers: ['src/portal.ts'] });
    const { handler, seen } = await portal();
    const client = await connect(handler, await token('dana@acme.com'));

    story.when('the reader calls billing__get_case');
    const result = await client.callTool({ name: 'billing__get_case', arguments: { id: 'C7' } });

    story.then('billing answers, and only billing saw the call, with its own key');
    expect(firstText(result)).toBe('case C7');
    expect(seen.filter((line) => line.endsWith(' get_case'))).toEqual([
      'billing.vendor.com Bearer billing-key get_case',
    ]);
    await client.close();
  });

  it('still refuses what the policy does not grant, behind the portal', async () => {
    const { handler, seen } = await portal();
    const client = await connect(handler, await token('dana@acme.com'));

    const message = await messageOf(client.callTool({ name: 'cases__update_case', arguments: { id: 'C1' } }));

    expect(message).not.toBe('no error — the call went through');
    expect(seen.some((line) => line.endsWith('update_case'))).toBe(false);
    await client.close();
  });

  it('keeps listing the others when one server is down', async () => {
    const { handler } = await portal({ down: BILLING });
    const client = await connect(handler, await token('dana@acme.com'));

    expect(names((await client.listTools()).tools)).toEqual(['cases__get_case', 'cases__search_cases']);
    await client.close();
  });

  it('keeps listing the others when one server answers a malformed page', async ({ task }) => {
    story.init(task, { tags: ['portal'], covers: ['src/portal.ts'] });
    const errors: Array<string> = [];

    story.given('billing answers tools/list with a nextCursor that is a number');

    const handler = createPortal({
      compiled: await compileOrThrow({
        policy: definePolicy(SPEC),
        contracts: { cases: recorded(), billing: billingContract() },
      }),
      authenticate: async () => ({ token: 'token', clientId: 'client', scopes: ['mcp'] }),
      servers: {
        cases: answering({ tools: [{ name: 'get_case' }] }),
        billing: answering({ tools: [], nextCursor: 123 }),
      },
      onServerError: (server, reason) => errors.push(`${server}: ${reason}`),
    });

    story.when('a caller lists tools through the portal');

    const response = await handler(
      new Request('https://proxy.example/mcp', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'mcp-method': 'tools/list' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      }),
    );

    story.then('cases is listed, and billing is reported as left out');
    expect(await response.json()).toMatchObject({ result: { tools: [{ name: 'cases__get_case' }] } });
    expect(errors).toEqual(['billing: answered a listing whose nextCursor is not a string']);
  });

  it('leaves out a server whose listing runs past the page limit, rather than list half of it', async ({
    task,
  }) => {
    story.init(task, { tags: ['portal'], covers: ['src/portal.ts'] });
    const errors: Array<string> = [];

    story.given('billing answers every page of tools/list with another cursor');

    const handler = createPortal({
      compiled: await compileOrThrow({
        policy: definePolicy(SPEC),
        contracts: { cases: recorded(), billing: billingContract() },
      }),
      authenticate: async () => ({ token: 'token', clientId: 'client', scopes: ['mcp'] }),
      servers: {
        cases: answering({ tools: [{ name: 'get_case' }] }),
        billing: answering({ tools: [{ name: 'create_invoice' }], nextCursor: 'more' }),
      },
      onServerError: (server, reason) => errors.push(`${server}: ${reason}`),
    });

    story.when('a caller lists tools through the portal');

    const response = await handler(
      new Request('https://proxy.example/mcp', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'mcp-method': 'tools/list' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} }),
      }),
    );

    story.then('only cases is listed, and billing is reported as left out');
    expect(await response.json()).toMatchObject({ result: { tools: [{ name: 'cases__get_case' }] } });
    expect(errors).toEqual(['billing: listed more than 50 pages']);
  });

  it('routes a resource read to the server that recorded the URI', async () => {
    const { handler, seen } = await portal();
    const client = await connect(handler, await token('dana@acme.com'));

    await client.readResource({ uri: 'cases://all' });
    expect(seen.at(-1)?.startsWith('cases.vendor.com Bearer cases-key')).toBe(true);
    await client.close();
  });

  it('lists and fetches prompts under their server name too', async () => {
    const { handler, seen } = await portal();
    const client = await connect(handler, await token('dana@acme.com'));

    expect(names((await client.listPrompts()).prompts)).toEqual(['cases__triage']);
    await client.getPrompt({ name: 'cases__triage' });
    expect(seen.at(-1)).toBe('cases.vendor.com Bearer cases-key triage');
    await client.close();
  });

  it('refuses a resource no server records, and a completion for a server that is not here', async () => {
    const { handler, seen } = await portal();
    const before = seen.length;

    const unrecorded = await handler(await rpc('resources/read', { uri: 'payroll://all' }));

    expect(await unrecorded.json()).toMatchObject({
      error: { message: expect.stringContaining('no server here records it') },
    });

    const completion = await handler(
      await rpc('completion/complete', {
        ref: { type: 'ref/prompt', name: 'payroll__triage' },
        argument: { name: 'case', value: 'C' },
      }),
    );

    expect(await completion.json()).toMatchObject({ error: { code: -32_602 } });
    expect(seen.length).toBe(before);
  });

  it('refuses a name that belongs to no server, and a message that repeats a key', async () => {
    const { handler } = await portal();

    const unknown = await handler(
      await rpc('tools/call', { name: 'payroll__run', arguments: {} }, { name: 'payroll__run' }),
    );

    expect(await unknown.json()).toMatchObject({ error: { code: -32_602 } });

    // Read last-wins, this is a valid listing; the portal refuses it before it can be read either way.
    const repeated = await handler(
      await rpc(
        'tools/list',
        {},
        { body: '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{},"method":"tools/list"}' },
      ),
    );

    expect(await repeated.json()).toMatchObject({ error: { code: -32_600 } });
  });
});

/** Runs a script through the deployment's `execute` tool, as the reader. */
async function execute(code: string, codeMode: CodeModeOptions = {}) {
  const deployment = await portal({ codeMode });
  const client = await connect(deployment.handler, await token('dana@acme.com'));
  const result = await client.callTool({ name: 'execute', arguments: { code } });

  await client.close();

  return { text: firstText(result), isError: result.isError === true, seen: deployment.seen };
}

describe('one check of the caller, at the edge of a portal', () => {
  it('refuses to run a script for a caller with no token, before any script starts', async ({ task }) => {
    story.init(task, {
      tags: ['portal', 'code-mode', 'security'],
      covers: ['src/code-mode.ts', 'src/authenticate.ts'],
    });
    const { handler, seen } = await portal({ codeMode: {} });

    story.when('an execute request arrives with no Authorization header');

    const request = await rpc(
      'tools/call',
      { name: 'execute', arguments: { code: "return await cases.get_case({ id: 'C1' });" } },
      { name: 'execute' },
    );

    request.headers.delete('authorization');
    const response = await handler(request);

    story.then('the answer is the 401 challenge, and no upstream was reached');
    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toContain('Bearer');
    expect(seen).toEqual([]);
  });

  it('runs a script under required DPoP on one proof from the caller, and refuses that proof again', async ({
    task,
  }) => {
    story.init(task, {
      tags: ['portal', 'code-mode', 'dpop'],
      covers: ['src/code-mode.ts', 'src/authenticate.ts'],
    });
    const { handler } = await portal({ codeMode: {}, dpop: true });
    const key = await newKey();
    const bearer = await token('dana@acme.com', { jkt: key.jkt });
    const bound = { bearer, dpopProof: await proof(key, bearer) };

    story.when('dana runs a script that lists her tools and calls one, presenting one proof');
    const code = "return await cases.get_case({ id: 'C1' });";
    const ran = await handler(await boundCall('execute', { code }, bound));

    story.then('the script ran its call, and the same proof is refused as a replay');
    expect(await ran.json()).toMatchObject({ result: { content: [{ text: '"case C1"' }] } });
    expect((await handler(await boundCall('execute', { code }, bound))).status).toBe(401);
  });

  it('accepts one DPoP proof once across the whole portal, not once per server', async ({ task }) => {
    story.init(task, {
      tags: ['portal', 'dpop', 'security'],
      covers: ['src/portal.ts', 'src/authenticate.ts'],
    });
    const { handler } = await portal({ dpop: true });
    const key = await newKey();
    const bearer = await token('dana@acme.com', { jkt: key.jkt });
    const bound = { bearer, dpopProof: await proof(key, bearer) };

    story.when('a proof spent on a call to cases is presented again on a call to billing');
    const first = await handler(await boundCall('cases__get_case', { id: 'C1' }, bound));
    const replayed = await handler(await boundCall('billing__get_case', { id: 'C1' }, bound));

    story.then('the first call is served and the replay is refused');
    expect(first.status).toBe(200);
    expect(replayed.status).toBe(401);
  });
});

describe('code mode at the portal', () => {
  it('lists execute beside the tools, and describes only the ones this caller can reach', async ({
    task,
  }) => {
    story.init(task, { tags: ['portal', 'code-mode'], covers: ['src/code-mode.ts'] });
    const { handler } = await portal({ codeMode: {} });
    const client = await connect(handler, await token('dana@acme.com'));
    const { tools } = await client.listTools();
    const execute = tools.find((tool) => tool.name === 'execute');

    story.then('execute is listed, and its description names the reader tools and not update_case');
    expect(names(tools)).toContain('cases__get_case');
    expect(execute?.description).toContain('cases.get_case(args)');
    expect(execute?.description).not.toContain('update_case');
    await client.close();
  });

  it("runs a script whose calls each go through the caller's own proxy", async ({ task }) => {
    story.init(task, { tags: ['portal', 'code-mode'], covers: ['src/code-mode.ts'] });

    story.when('a script reads one case from cases and one from billing');

    const { text, seen } = await execute(
      "const a = await cases.get_case({ id: 'C1' }); const b = await billing.get_case({ id: 'C2' }); log('done'); return [a, b];",
    );

    story.then('both answers come back, and each server saw its own call with its own key');
    expect(text).toBe('["case C1","case C2"]');
    expect(seen.filter((line) => line.endsWith(' get_case'))).toEqual([
      'cases.vendor.com Bearer cases-key get_case',
      'billing.vendor.com Bearer billing-key get_case',
    ]);
  });

  it('cannot reach a tool the policy withholds from the caller', async ({ task }) => {
    story.init(task, { tags: ['portal', 'code-mode'], covers: ['src/code-mode.ts'] });

    story.when("a reader's script calls update_case, through the api and around it");

    const { text, seen } = await execute(
      "return [typeof cases.update_case, await servers.cases.update_case?.({ id: 'C1' })];",
    );

    story.then('the script has no such function, and no server saw the call');
    expect(text).toBe('["undefined",null]');
    expect(seen.some((line) => line.endsWith('update_case'))).toBe(false);
  });

  it('gives a script no network, process, module loader or code generation', async ({ task }) => {
    story.init(task, { tags: ['portal', 'code-mode'], covers: ['src/code-mode.ts'] });

    const { text } = await execute(
      "let made; try { made = (() => {}).constructor('return 1')(); } catch { made = 'refused'; } return [typeof fetch, typeof process, typeof require, typeof setTimeout, made];",
    );

    expect(text).toBe('["undefined","undefined","undefined","undefined","refused"]');
  });

  it('stops a script that runs past its deadline, or makes too many calls', async () => {
    const forever = await execute('while (true) {}', { timeoutMs: 500 });

    expect(forever).toMatchObject({ isError: true, text: 'The script ran past 500 ms.' });

    const greedy = await execute("for (let i = 0; i < 5; i++) await cases.get_case({ id: 'C' + i });", {
      maxCalls: 2,
    });

    expect(greedy).toMatchObject({ isError: true, text: 'A script may make at most 2 calls.' });
  });
});

describe('servers whose names cannot be variables', () => {
  it('calls each server by an alias the script can bind, and says which', async ({ task }) => {
    story.init(task, { tags: ['code-mode'], covers: ['src/code-mode.ts'] });
    const called: Array<string> = [];

    story.given('servers named class, log, servers and payments-eu');
    const tools = { class: ['action'], log: ['action'], servers: ['action'], 'payments-eu': ['action'] };

    story.when('a script calls each by its alias');

    const outcome = await runScript(
      'return [await class_.action({}), await log_.action({}), await servers_.action({}), await payments_eu.action({})];',
      {
        tools,
        options: {},
        call: async (server, tool) => {
          called.push(`${server}/${tool}`);

          return server;
        },
      },
    );

    story.then('every call reached the server it named');
    expect(outcome).toMatchObject({ ok: true, value: ['class', 'log', 'servers', 'payments-eu'] });
    expect(called).toEqual(['class/action', 'log/action', 'servers/action', 'payments-eu/action']);
    expect([...aliasesOf(Object.keys(tools))]).toEqual([
      ['class', 'class_'],
      ['log', 'log_'],
      ['payments-eu', 'payments_eu'],
      ['servers', 'servers_'],
    ]);
  });
});

/** Every request as the same caller, for a portal tested without tokens. */
const anyone = async () => ({ token: 'token', clientId: 'client', scopes: ['mcp'] });

describe('tool names outside ASCII', () => {
  it('lets a script call a tool whose name is not ASCII, and the call reaches its server', async ({
    task,
  }) => {
    story.init(task, { tags: ['portal', 'code-mode'], covers: ['src/code-mode.ts', 'src/portal-wire.ts'] });
    const reached: Array<{ header: string | null; name: string | undefined }> = [];

    const REQUEST = z.object({
      id: z.number(),
      method: z.string(),
      params: z.looseObject({ name: z.string().optional() }),
    });

    story.given('cases offers a tool named 検索');

    const cases: Handler = async (request) => {
      const message = REQUEST.parse(await request.json());

      if (message.method === 'tools/list') {
        return Response.json({ jsonrpc: '2.0', id: message.id, result: { tools: [{ name: '検索' }] } });
      }

      reached.push({ header: request.headers.get('mcp-name'), name: message.params.name });

      return Response.json({
        jsonrpc: '2.0',
        id: message.id,
        result: { content: [{ type: 'text', text: 'found' }] },
      });
    };

    const portal = createPortal({
      compiled: await compileOrThrow({
        policy: definePolicy(SPEC),
        contracts: { cases: recorded(), billing: billingContract() },
      }),
      authenticate: anyone,
      servers: { cases, billing: answering({ tools: [] }) },
    });

    story.when('a script calls it');

    const response = await withCodeMode(
      portal,
      anyone,
    )(
      new Request('https://proxy.example/mcp', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'mcp-method': 'tools/call', 'mcp-name': 'execute' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'execute', arguments: { code: "return await cases['検索']({});" } },
        }),
      }),
    );

    story.then('the answer comes back, and cases saw the name in the body and base64 in Mcp-Name');
    expect(await response.json()).toMatchObject({ result: { content: [{ text: '"found"' }] } });
    expect(reached).toEqual([{ header: expect.stringMatching(/^=\?base64\?.+\?=$/u), name: '検索' }]);
  });
});

describe('tasks and skills behind a portal', () => {
  const MESSAGE = z.looseObject({
    method: z.string(),
    params: z.looseObject({ taskId: z.string().optional(), uri: z.string().optional() }),
  });

  const REFUNDS = {
    uri: 'skill://refunds/SKILL.md',
    frontmatter: { name: 'refunds', description: 'Refund a payment.' },
    resources: [{ uri: 'skill://refunds/SKILL.md', digest: `sha256:${'0'.repeat(64)}`, size: 10 }],
  };

  /** A server that knows one task and lists one skill, and says which requests reached it. */
  const fake =
    (name: string, owns: { task: string; skill: string }, asked: Array<string>): Handler =>
    async (request) => {
      const { method, params } = MESSAGE.parse(await request.json());

      asked.push(`${name} ${method}`);

      if (method === 'skills/list') {
        return answering({ skills: [{ uri: owns.skill }] })();
      }

      if (method === 'skills/get') {
        return answering({ skill: { uri: params.uri ?? '' } })();
      }

      return params.taskId === owns.task
        ? answering(method === 'tasks/get' ? { taskId: owns.task, status: 'working' } : {})()
        : Response.json({
            jsonrpc: '2.0',
            id: 1,
            error: { code: -32_602, message: 'Invalid params: no task.' },
          });
    };

  async function portalOverFakes() {
    const asked: Array<string> = [];

    const compiled = await compileOrThrow({
      policy: definePolicy({
        ...SPEC,
        servers: {
          ...SPEC.servers,
          billing: { ...SPEC.servers?.['billing'], skills: { refunds: 'cases:read' } },
        },
      }),
      contracts: { cases: recorded(), billing: { ...billingContract(), 'skill:refunds': REFUNDS } },
    });

    const handler = createPortal({
      servers: {
        cases: fake('cases', { task: 'task-c', skill: 'skill://triage/SKILL.md' }, asked),
        billing: fake('billing', { task: 'task-b', skill: REFUNDS.uri }, asked),
      },
      compiled,
      authenticate: async () => ({ token: 'caller', clientId: 'claude', scopes: ['mcp'] }),
    });

    return { handler, asked };
  }

  it('sends a task request to the server that started the task, and to no other', async ({ task }) => {
    story.init(task, { tags: ['portal', 'tasks'], covers: ['src/portal.ts'] });
    const { handler, asked } = await portalOverFakes();

    story.when('the caller cancels a task that billing started');
    const cancel = await handler(await rpc('tasks/cancel', { taskId: 'task-b' }, { name: 'task-b' }));

    story.then('only billing receives the cancel');
    expect(await cancel.json()).toMatchObject({ result: {} });
    expect(asked.filter((line) => line.endsWith('tasks/cancel'))).toEqual(['billing tasks/cancel']);

    story.and('a task no server started is refused');
    const unknown = await handler(await rpc('tasks/get', { taskId: 'task-x' }, { name: 'task-x' }));
    expect(await unknown.json()).toMatchObject({ error: { code: -32_602 } });
  });

  it('lists every server skills together, and sends a skill to the server that recorded it', async ({
    task,
  }) => {
    story.init(task, { tags: ['portal', 'skills'], covers: ['src/portal.ts'] });
    const { handler, asked } = await portalOverFakes();

    const listed = z
      .object({ result: z.object({ skills: z.array(z.object({ uri: z.string() })) }) })
      .parse(await (await handler(await rpc('skills/list', {}))).json());

    expect(listed.result.skills.map((skill) => skill.uri).toSorted()).toEqual([
      'skill://refunds/SKILL.md',
      'skill://triage/SKILL.md',
    ]);

    await handler(await rpc('skills/get', { uri: REFUNDS.uri }));
    expect(asked.at(-1)).toBe('billing skills/get');
  });
});
