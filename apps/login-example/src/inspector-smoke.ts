#!/usr/bin/env node
/**
 * Drives the real `mcp-authz serve` with MCP Inspector's CLI, as three people.
 *
 * It starts a local OpenID issuer (keys made here, tokens signed here), the
 * test-server as the upstream, and `mcp-authz serve` from a config written to
 * a temp directory, then asks Inspector what each person can list and call.
 * Exits non-zero when any answer is not the one the policy gives.
 *
 * Needs a Node that Inspector supports (^22.23.4, ^24.22.1 or >=26.12.1) and a
 * built mcp-authz (`pnpm build`).
 */
import { execFile, spawn } from 'node:child_process';
import { createSign, generateKeyPairSync, randomUUID } from 'node:crypto';
import { copyFileSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import type { DeploymentConfig } from 'mcp-authz/config';
import { listen } from 'mcp-authz-test-server/src/server';
import { z } from 'zod';
import { DOCUMENT } from './policy';

const INSPECTOR = '@modelcontextprotocol/inspector@2.19.0';
const PORT = 8765;
const MCP_URL = `http://127.0.0.1:${PORT}/mcp`;
const here = import.meta.dirname;
const cli = join(here, '../../../packages/mcp-authz/dist/cli.js');

const base64url = (value: string | Buffer) => Buffer.from(value).toString('base64url');

/** A local issuer: metadata and keys over HTTP, and a way to mint its tokens. */
async function issuer() {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'smoke', alg: 'RS256', use: 'sig' };
  let origin = '';

  const server = createServer((request, response) => {
    const body =
      request.url === '/jwks'
        ? { keys: [jwk] }
        : {
            issuer: origin,
            authorization_endpoint: `${origin}/authorize`,
            token_endpoint: `${origin}/token`,
            jwks_uri: `${origin}/jwks`,
            response_types_supported: ['code'],
          };

    response.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(body));
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });
  origin = `http://127.0.0.1:${z.object({ port: z.number() }).parse(server.address()).port}`;

  const mint = (email: string) => {
    const now = Math.floor(Date.now() / 1000);
    const header = base64url(JSON.stringify({ alg: 'RS256', typ: 'at+jwt', kid: 'smoke' }));

    const payload = base64url(
      JSON.stringify({
        iss: origin,
        sub: email,
        aud: MCP_URL,
        email,
        email_verified: true,
        scope: 'mcp',
        client_id: 'inspector',
        iat: now,
        exp: now + 600,
        jti: randomUUID(),
      }),
    );

    const signature = createSign('RSA-SHA256').update(`${header}.${payload}`).sign(privateKey);

    return `${header}.${payload}.${base64url(signature)}`;
  };

  return { origin, mint, close: () => server.close() };
}

/** The deployment's files: config, policy and the recorded contract, in a fresh directory. */
function deployment(config: DeploymentConfig): string {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-authz-inspector-'));

  mkdirSync(join(dir, 'contracts'));
  copyFileSync(join(here, 'contracts/cases.schema.json'), join(dir, 'contracts/cases.schema.json'));

  writeFileSync(join(dir, 'mcp-authz.policy.json'), JSON.stringify(DOCUMENT));

  writeFileSync(join(dir, 'mcp-authz.config.json'), JSON.stringify(config));

  return join(dir, 'mcp-authz.config.json');
}

/** What Inspector said: a result, with any tools it listed, or why it failed. */
type Answer = { ok: true; tools: Array<string>; text: string } | { ok: false; error: string };

const RESULT = z.looseObject({
  tools: z.array(z.looseObject({ name: z.string() })).optional(),
  isError: z.boolean().optional(),
});

const FAILED = z.object({ stdout: z.string().default(''), stderr: z.string().default('') });

const run = promisify(execFile);

/** One Inspector CLI call as the holder of `token`. */
async function inspect(token: string, ...args: Array<string>): Promise<Answer> {
  // An ad-hoc run defaults to the legacy era; this proxy serves 2026-07-28 only.
  const era = args.includes('--protocol-era') ? [] : ['--protocol-era', 'modern'];
  const target = ['--cli', MCP_URL, '--transport', 'http', ...era];

  try {
    const { stdout } = await run(
      'npx',
      ['-y', INSPECTOR, ...target, '--header', `Authorization: Bearer ${token}`, ...args],
      { timeout: 120_000 },
    );

    const result = RESULT.parse(JSON.parse(stdout));

    return result.isError === true
      ? { ok: false, error: stdout }
      : { ok: true, tools: (result.tools ?? []).map((tool) => tool.name).toSorted(), text: stdout };
  } catch (error) {
    const { stdout, stderr } = FAILED.catch({ stdout: '', stderr: String(error) }).parse(error);

    return { ok: false, error: `${stdout}${stderr}`.trim().split('\n').at(-1) ?? '' };
  }
}

async function until(ready: () => Promise<boolean>, what: string): Promise<void> {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (await ready().catch(() => false)) {
      return;
    }

    await sleep(100);
  }

  throw new Error(`${what} did not start`);
}

const failures: Array<string> = [];

function check(what: string, passed: boolean, answer: Answer): void {
  process.stdout.write(`${passed ? 'ok  ' : 'FAIL'} ${what}\n`);

  if (!passed) {
    failures.push(what);
    process.stdout.write(
      `     ${JSON.stringify(answer)
        .replaceAll(/eyJ[\w.-]+/gu, '<token>')
        .slice(0, 2000)}\n`,
    );
  }
}

const listed = (answer: Answer) => (answer.ok ? answer.tools.join(',') : '');
const failedWith = (answer: Answer, pattern: RegExp) => !answer.ok && pattern.test(answer.error);

const idp = await issuer();
const upstreamKey = randomUUID();

process.env.TOKEN = upstreamKey;

const upstream = await listen(0);

const config = deployment({
  url: MCP_URL,
  port: PORT,
  login: { provider: 'oidc', issuer: idp.origin },
  servers: { cases: { url: upstream.url, bearer: { $env: 'CASES_TOKEN' } } },
  audit: 'off',
});

const serve = spawn(process.execPath, [cli, 'serve', config], {
  env: { ...process.env, CASES_TOKEN: upstreamKey },
  stdio: ['ignore', 'inherit', 'inherit'],
});

try {
  await until(async () => (await fetch(MCP_URL, { method: 'POST' })).status === 401, 'mcp-authz serve');

  const dana = idp.mint('dana@foo.com');
  const reader = 'count_cases,get_account,get_case,search_cases';
  const danaTools = await inspect(dana, '--method', 'tools/list');

  check('dana (reader) lists only the read tools', listed(danaTools) === reader, danaTools);

  const aliceTools = await inspect(idp.mint('alice@foo.com'), '--method', 'tools/list');

  check(
    'alice (editor) lists the write tools too',
    listed(aliceTools) === 'count_cases,get_account,get_case,search_cases,transfer_credit,update_case',
    aliceTools,
  );

  const read = await inspect(
    dana,
    '--method',
    'tools/call',
    '--tool-name',
    'get_case',
    '--tool-arg',
    'id=C1',
  );

  check('dana can call get_case', read.ok && read.text.includes('C1'), read);

  // Inspector calls only what the server listed, so the hidden tool never leaves the client.
  const write = await inspect(
    dana,
    '--method',
    'tools/call',
    '--tool-name',
    'update_case',
    '--tool-arg',
    'id=C1',
  );

  check(
    'dana cannot call update_case: it is not in her listing',
    failedWith(write, /'update_case' not found/u),
    write,
  );

  const stranger = await inspect(idp.mint('sam@other.com'), '--method', 'tools/list');

  check('sam (no rule matches) is refused with a 403', failedWith(stranger, /HTTP 403/u), stranger);

  const negotiated = await inspect(dana, '--protocol-era', 'auto', '--method', 'tools/list');

  check(
    'an Inspector left to negotiate (auto) reaches the modern era',
    listed(negotiated) === reader,
    negotiated,
  );

  const forged = await inspect(`${dana.slice(0, -4)}AAAA`, '--method', 'tools/list');

  check('a token with a forged signature is refused', !forged.ok, forged);
} finally {
  serve.kill();
  upstream.close();
  idp.close();
}

process.stdout.write(
  failures.length === 0 ? '\nAll Inspector checks passed.\n' : `\n${failures.length} failed.\n`,
);

process.exitCode = failures.length === 0 ? 0 : 1;
