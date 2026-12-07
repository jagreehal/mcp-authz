import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createServer } from 'node:http';
import { createMcpHandler, McpServer } from '@modelcontextprotocol/server';
import { toNodeHandler } from '@modelcontextprotocol/node';
import { z } from 'zod';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { main } from './cli';

const permissionsModule = z.object({ PERMISSIONS: z.record(z.string(), z.string()) });

const dir = mkdtempSync(join(tmpdir(), 'mcp-authz-cli-'));

type Json = z.infer<ReturnType<typeof z.json>>;

function file(name: string, value: Json): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value));

  return path;
}

const POLICY = file('policy.json', {
  roles: { reader: ['cases:read'], editor: ['cases:read', 'cases:write'] },
  rules: [
    { match: { domain: 'acme.com' }, role: 'reader' },
    { match: { email: 'alice@acme.com' }, role: 'editor' },
    { match: { sub: 'auth0|gone' }, deny: true },
  ],
});

const CAPABILITIES = file('caps.json', {
  get_case: 'cases:read',
  update_case: 'cases:write',
});

const ALICE = file('alice.json', {
  iss: 'https://auth.acme.com',
  sub: 'auth0|alice',
  email: 'alice@acme.com',
  email_verified: true,
  hd: 'acme.com',
});

let out: string;
let err: string;

beforeEach(() => {
  out = '';
  err = '';
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
    out += String(chunk);

    return true;
  });
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
    err += String(chunk);

    return true;
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

it('prints usage for --help', () => {
  expect(main(['--help'])).toBe(0);
  expect(out).toContain('mcp-authz check');
  expect(err).toBe('');
});

it('points the commands mcp-contract runs at mcp-contract', () => {
  expect(main(['wrap', '--allow', 'a', '--', 'node', 'x'])).toBe(1);
  expect(err).toContain('npx -y mcp-contract wrap --help');

  expect(main(['check', join(dir, 'cases.jsonc')])).toBe(1);
  expect(err).toContain('run: mcp-contract check');
});

describe('check', () => {
  it('reconciles the policy against the capabilities that use it', () => {
    expect(main(['check', POLICY, '--capabilities', CAPABILITIES])).toBe(0);
    expect(out).toContain('2 roles');
    expect(out).toContain('2 permissions');
  });

  it('fails on a capability no role can reach, naming it', () => {
    const orphan = file('orphan.json', { get_case: 'cases:read', wipe: 'cases:delete' });

    expect(main(['check', POLICY, '--capabilities', orphan])).toBe(1);
    expect(err).toContain('wipe');
    expect(err).toContain('cases:delete');
  });

  it('warns about a permission no capability requires, without failing', () => {
    const partial = file('partial.json', { get_case: 'cases:read' });

    expect(main(['check', POLICY, '--capabilities', partial])).toBe(0);
    expect(out).toContain('cases:write');
    expect(out).toContain('no registered capability');
  });
});

describe('explain', () => {
  it('names every rule that matched, not just the outcome', () => {
    expect(main(['explain', POLICY, '--identity', ALICE, '--capabilities', CAPABILITIES])).toBe(0);

    expect(out).toContain('rule 0');
    expect(out).toContain('domain=acme.com');
    expect(out).toContain('rule 1');
    expect(out).toContain('email=alice@acme.com');
    expect(out).toContain('cases:write');
    expect(out).toContain('update_case');
  });

  it('shows a caller who matched nothing holding nothing', () => {
    const outsider = file('sam.json', {
      iss: 'https://auth.acme.com',
      sub: 'auth0|sam',
      email: 'sam@other.com',
      email_verified: true,
    });

    expect(main(['explain', POLICY, '--identity', outsider])).toBe(0);
    expect(out).toContain('none, so this caller holds nothing');
  });

  it('points at the deny rule when one empties the grant', () => {
    const departed = file('gone.json', {
      iss: 'https://auth.acme.com',
      sub: 'auth0|gone',
      email: 'gone@acme.com',
      email_verified: true,
      hd: 'acme.com',
    });

    expect(main(['explain', POLICY, '--identity', departed])).toBe(0);
    expect(out).toContain('Rule 2 denies');
    expect(out).toMatch(/Permissions\n {2}none/);
  });
});

describe('record', () => {
  it('writes a permission map naming what the connector registers', async () => {
    const out = join(dir, 'permissions.ts');

    const code = await main(['record', 'src/__fixtures__/connector.ts', '--out', out]);

    expect(code).toBe(0);
    const generated = permissionsModule.parse(await import(pathToFileURL(out).href));
    expect(generated.PERMISSIONS).toEqual({
      get_case: 'TODO:unassigned',
      'prompt:triage': 'TODO:unassigned',
      update_case: 'TODO:unassigned',
    });
  });

  it('prints only the module, so `record > permissions.ts` is a valid file', async () => {
    expect(await main(['record', 'src/__fixtures__/connector.ts'])).toBe(0);

    // The fixture advertises no resources. Anything the SDK says about that lands
    // in the redirected file and makes it fail to parse.
    expect(out).not.toContain('does not advertise');
    expect(out.trimStart().startsWith('//')).toBe(true);
  });

  it('records an upstream nobody can wrap, given only its URL', async () => {
    const upstream = createMcpHandler(() => {
      const server = new McpServer({ name: 'vendor', version: '9.9.9' }, { capabilities: { tools: {} } });
      server.registerTool(
        'get_case',
        { description: 'Read one case', inputSchema: z.object({ id: z.string() }) },
        async () => ({ content: [] }),
      );

      return server;
    });

    const handler = toNodeHandler(upstream);
    const http = createServer((request, response) => void handler(request, response));
    await new Promise<void>((ready) => {
      http.listen(0, '127.0.0.1', ready);
    });
    const { port } = z.object({ port: z.number() }).parse(http.address());
    const out = join(dir, 'upstream-permissions.ts');

    try {
      const code = await main([
        'record',
        '--upstream',
        `http://127.0.0.1:${port}/mcp`,
        '--token',
        'service-token',
        '--out',
        out,
      ]);

      expect(code).toBe(0);
      const generated = permissionsModule.parse(await import(pathToFileURL(out).href));
      expect(generated.PERMISSIONS).toEqual({ get_case: 'TODO:unassigned' });
    } finally {
      await new Promise<void>((closed) => {
        http.close(() => closed());
      });
    }
  });

  it('checks a policy against the TypeScript map that record wrote', async () => {
    // record emits a module; check took JSON only, so the documented loop —
    // record, price the TODOs, check against the policy — could not close.
    const map = join(dir, 'priced-permissions.ts');
    writeFileSync(
      map,
      "export const PERMISSIONS = { get_case: 'cases:read', update_case: 'cases:write' } as const;\n",
    );

    const code = await main(['check', POLICY, '--capabilities', map]);

    expect(code).toBe(0);
    expect(out).toContain('2 permissions');
  });

  it('fails CI when the live capabilities no longer match the committed map', async () => {
    const map = join(dir, 'stale-permissions.ts');
    writeFileSync(
      map,
      [
        "export const PERMISSIONS = { get_case: 'cases:read', 'prompt:triage': 'cases:read' } as const;",
        "export const DEFINITIONS = { get_case: { name: 'get_case', description: 'Old words' }, 'prompt:triage': {} };",
      ].join('\n'),
    );

    const code = await main(['record', 'src/__fixtures__/connector.ts', '--check', map]);

    expect(code).toBe(1);
    // update_case exists on the server and was never priced.
    expect(out).toContain('update_case');
    // get_case is priced, but is not the tool that was recorded, and the
    // output says what moved rather than only that something did.
    expect(out).toContain('~ get_case');
    expect(out).toContain('description was: "Old words"');
  });

  it('fails a map whose record misses a priced capability, whole or in part', async () => {
    // Written by hand, or with an entry lost. A check that skipped what it
    // cannot compare would read as a pass while comparing less than it says.
    const map = join(dir, 'gap.ts');
    writeFileSync(
      map,
      "export const PERMISSIONS = { get_case: 'cases:read', update_case: 'cases:write', 'prompt:triage': 'cases:read' } as const;\n",
    );

    expect(await main(['record', 'src/__fixtures__/connector.ts', '--check', map])).toBe(1);
    expect(out).toContain('? get_case');
    expect(out).toContain('priced, but DEFINITIONS has no record of it');

    out = '';
    const full = join(dir, 'full.ts');
    await main(['record', 'src/__fixtures__/connector.ts', '--out', full]);

    const { PERMISSIONS, DEFINITIONS } = permissionsModule
      .extend({ DEFINITIONS: z.record(z.string(), z.json()) })
      .parse(await import(pathToFileURL(full).href));

    const kept = { ...DEFINITIONS };
    delete kept.update_case;
    const partial = join(dir, 'partial.ts');
    writeFileSync(
      partial,
      `export const PERMISSIONS = ${JSON.stringify(PERMISSIONS)};\nexport const DEFINITIONS = ${JSON.stringify(kept)};\n`,
    );
    out = '';
    expect(await main(['record', 'src/__fixtures__/connector.ts', '--check', partial])).toBe(1);
    expect(out).toContain('? update_case');
  });
});

it('still takes a path after --, as a policy path', () => {
  expect(main(['check', '--', POLICY])).toBe(0);
  expect(out).toContain('2 roles');
});

describe('--fail-on', () => {
  it('passes drift below the level asked, and still says what moved', async () => {
    // Only update_case is new: additive, so it fails by default and passes at dangerous.
    const map = join(dir, 'one-new.ts');
    await main(['record', 'src/__fixtures__/connector.ts', '--out', map]);
    const text = readFileSync(map, 'utf8').replace(/\n {2}update_case: [^\n]*/, '');
    const trimmed = join(dir, 'one-new-trimmed.ts');
    writeFileSync(trimmed, text.replace(/\n {2}update_case: \{[\s\S]*?\n {2}\},/, ''));
    out = '';

    expect(await main(['record', 'src/__fixtures__/connector.ts', '--check', trimmed])).toBe(1);
    expect(out).toContain('(1 additive)');
    expect(out).toContain('+ update_case  [additive]');

    out = '';
    expect(
      await main(['record', 'src/__fixtures__/connector.ts', '--check', trimmed, '--fail-on', 'dangerous']),
    ).toBe(0);
    expect(out).toContain('Nothing reaches --fail-on dangerous, so this passes.');
  });
});
