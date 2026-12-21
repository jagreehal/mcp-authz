import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';

/** `mcp-authz serve` as an operator runs it: its own process, a real port and a real signal. */

const ENTRY = join(import.meta.dirname, 'cli.ts');
const WAIT = { timeout: 15_000, interval: 50 };

const running: Array<ChildProcess> = [];
const servers: Array<Server> = [];

afterEach(() => {
  for (const child of running.splice(0)) {
    child.kill('SIGKILL');
  }

  for (const server of servers.splice(0)) {
    server.close();
  }
});

async function listening(server: Server): Promise<number> {
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });

  return z.object({ port: z.number() }).parse(server.address()).port;
}

/** An authorization server that answers discovery, which is all serve reads from it at start. */
type Issuer = { url: string; server: Server; onRequest?: () => void };

async function issuer(answerAfterMs: number): Promise<Issuer> {
  const idp: Issuer = {
    url: '',
    server: createServer((request, response) => {
      idp.onRequest?.();
      answer(request, response);
    }),
  };

  const answer = (request: IncomingMessage, response: ServerResponse) => {
    const url = `http://${request.headers.host}`;

    setTimeout(() => {
      response.setHeader('Content-Type', 'application/json');
      response.end(
        JSON.stringify({
          issuer: url,
          authorization_endpoint: `${url}/authorize`,
          token_endpoint: `${url}/token`,
          jwks_uri: `${url}/jwks`,
          response_types_supported: ['code'],
        }),
      );
    }, answerAfterMs);
  };

  servers.push(idp.server);

  idp.url = `http://127.0.0.1:${await listening(idp.server)}`;

  return idp;
}

async function freePort(): Promise<number> {
  const server = createServer();
  const port = await listening(server);
  await new Promise((resolve) => {
    server.close(resolve);
  });

  return port;
}

const policy = (...tools: Array<string>) =>
  JSON.stringify({
    version: 1,
    roles: { reader: ['cases:read'] },
    rules: [{ match: { domain: 'acme.com' }, role: 'reader' }],
    servers: { cases: { tools: Object.fromEntries(tools.map((name) => [name, 'cases:read'])) } },
  });

const contract = (...tools: Array<string>) =>
  JSON.stringify({
    'x-mcp-contract-tools': Object.fromEntries(
      tools.map((name) => [name, { name, description: name, inputSchema: { type: 'object' } }]),
    ),
  });

/** A deployment in a folder of its own, served until the test ends. `whileStarting` files are written, then SIGUSR2 sent, while it starts. */
async function serve(
  policyFile: string,
  document: string,
  {
    answerAfterMs = 0,
    whileStarting,
  }: { answerAfterMs?: number; whileStarting?: Record<string, string> } = {},
) {
  const idp = await issuer(answerAfterMs);
  const dir = mkdtempSync(join(tmpdir(), 'mcp-authz-serve-'));
  const put = (name: string, text: string) => writeFileSync(join(dir, name), text);
  const port = await freePort();

  mkdirSync(join(dir, 'contracts'));
  put('contracts/cases.schema.json', contract('get_case'));
  put(policyFile, document);
  put(
    'mcp-authz.config.json',
    JSON.stringify({
      url: 'https://mcp.acme.com/mcp',
      port,
      policy: policyFile,
      login: { provider: 'oidc', issuer: idp.url },
      servers: { cases: { url: 'https://cases.acme.com/mcp', bearer: { $env: 'CASES_KEY' } } },
    }),
  );

  const child = spawn(
    process.execPath,
    ['--import', 'tsx', ENTRY, 'serve', join(dir, 'mcp-authz.config.json')],
    { env: { ...process.env, CASES_KEY: 'service-token' }, stdio: ['ignore', 'pipe', 'pipe'] },
  );

  let log = '';

  const collect = (chunk: Buffer) => {
    log += chunk.toString();
  };

  child.stdout.on('data', collect);
  child.stderr.on('data', collect);
  running.push(child);

  if (whileStarting !== undefined) {
    // Discovery comes after the files are read: the files change, and the signal lands, while it starts.
    idp.onRequest = () => {
      for (const [name, text] of Object.entries(whileStarting)) {
        put(name, text);
      }

      child.kill('SIGUSR2');
    };
  }

  await vi.waitFor(() => expect(log).toContain(`on :${port}`), WAIT);

  return {
    put,
    log: () => log,
    /** Takes the identity provider down. */
    idpDown: async () => {
      idp.server.closeAllConnections();
      await new Promise((resolve) => {
        idp.server.close(resolve);
      });
    },
    /** Asks for a reload, and resolves with what was logged once it says `outcome`. */
    reload: async (outcome: string) => {
      log = '';
      child.kill('SIGUSR2');
      await vi.waitFor(() => expect(log).toContain(outcome), WAIT);

      return log;
    },
    /** How many capabilities the live policy prices, from the health page. */
    priced: async () => {
      const health = await fetch(`http://127.0.0.1:${port}/health`);

      return z.object({ capabilities: z.number() }).parse(await health.json()).capabilities;
    },
  };
}

describe('mcp-authz serve, reloaded with SIGUSR2', { timeout: 60_000 }, () => {
  it('serves the new policy and contracts, and keeps the last good ones when the new do not compile', async () => {
    const deployed = await serve('policy.json', policy('get_case'));
    expect(await deployed.priced()).toBe(1);

    deployed.put('contracts/cases.schema.json', contract('get_case', 'list_cases'));
    deployed.put('policy.json', policy('get_case', 'list_cases'));
    expect(await deployed.priced()).toBe(1);
    const reloaded = await deployed.reload('Reloaded: bundle sha256:');
    expect(await deployed.priced()).toBe(2);

    const bundle = /sha256:[0-9a-f]{64}/u.exec(reloaded)?.[0];

    deployed.put('policy.json', '{ "version": 1,');
    await deployed.reload(`Reload failed, still serving bundle ${bundle}`);
    expect(await deployed.priced()).toBe(2);

    deployed.put('policy.json', policy('get_case', 'never_recorded'));
    const refused = await deployed.reload(`Reload failed, still serving bundle ${bundle}`);
    expect(refused).toContain("'never_recorded' is priced, but the contract");
    expect(await deployed.priced()).toBe(2);
  });

  it('applies a new policy while the identity provider is down, since the login is not read again', async () => {
    const deployed = await serve('policy.json', policy('get_case'));

    await deployed.idpDown();
    deployed.put('contracts/cases.schema.json', contract('get_case', 'list_cases'));
    deployed.put('policy.json', policy('get_case', 'list_cases'));
    await deployed.reload('Reloaded: bundle sha256:');
    expect(await deployed.priced()).toBe(2);
  });

  it('reloads, rather than stopping, when the signal comes while it starts', async () => {
    const deployed = await serve('policy.json', policy('get_case'), {
      answerAfterMs: 500,
      whileStarting: {
        'contracts/cases.schema.json': contract('get_case', 'list_cases'),
        'policy.json': policy('get_case', 'list_cases'),
      },
    });

    await vi.waitFor(async () => expect(await deployed.priced(), deployed.log()).toBe(2), WAIT);
  });

  it('says a policy module needs a restart, instead of serving the copy already loaded', async () => {
    const deployed = await serve('policy.mjs', `export default ${policy('get_case')};\n`);

    await deployed.reload('policy.mjs is a module, which Node loads once');
    expect(await deployed.priced()).toBe(1);
  });
});
