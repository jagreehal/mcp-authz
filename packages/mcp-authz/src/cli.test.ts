import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { identityFrom, main } from './cli';
import type { PolicySpec } from './policy';

const dir = mkdtempSync(join(tmpdir(), 'mcp-authz-cli-'));

type Json = z.infer<ReturnType<typeof z.json>>;

function file(name: string, value: Json | PolicySpec): string {
  const path = join(dir, name);
  writeFileSync(path, JSON.stringify(value));

  return path;
}

/** What mcp-contract record writes beside a config: each capability's definition, by label. */
function contract(folder: string, server: string, tools: Record<string, Json>): void {
  mkdirSync(join(dir, folder), { recursive: true });
  writeFileSync(
    join(dir, folder, `${server}.schema.json`),
    JSON.stringify({ 'x-mcp-contract-tools': tools }),
  );
}

const CASES = {
  get_case: { name: 'get_case', description: 'Read one case', inputSchema: { type: 'object' } },
  update_case: { name: 'update_case', description: 'Change one case', inputSchema: { type: 'object' } },
  close_case: { name: 'close_case', description: 'Close a case', inputSchema: { type: 'object' } },
};

contract('contracts', 'cases', CASES);

const DOCUMENT = {
  version: 1,
  roles: { reader: ['cases:read'], editor: ['cases:read', 'cases:write'] },
  rules: [
    { id: 'staff', match: { domain: 'acme.com' }, role: 'reader' },
    { id: 'alice', match: { issuer: 'https://auth.acme.com', email: 'alice@acme.com' }, role: 'editor' },
    { id: 'gone', match: { issuer: 'https://auth.acme.com', sub: 'auth0|gone' }, deny: true },
  ],
  servers: {
    cases: {
      tools: {
        get_case: 'cases:read',
        update_case: { permission: 'cases:write', approval: 'always' },
        close_case: false,
      },
    },
  },
} satisfies PolicySpec;

const POLICY = file('policy.json', DOCUMENT);

const identity = (name: string, claims: Record<string, Json>) =>
  file(`${name}.json`, { iss: 'https://auth.acme.com', email_verified: true, ...claims });

const ALICE = identity('alice', { sub: 'auth0|alice', email: 'alice@acme.com' });
const SHOUTY_ALICE = identity('shouty', { sub: 'auth0|alice2', email: 'ALICE@ACME.COM' });
const GONE = identity('gone', { sub: 'auth0|gone', email: 'gone@acme.com' });
const STRANGER = identity('stranger', { sub: 'auth0|eve', email: 'eve@elsewhere.com' });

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
});

it('prints usage for --help', async () => {
  expect(await main(['--help'])).toBe(0);
  expect(out).toContain('mcp-authz check');
  expect(err).toBe('');
});

it('points recording, and the other commands mcp-contract runs, at mcp-contract', async () => {
  expect(await main(['record', 'cases.jsonc', '--url', 'https://x'])).toBe(1);
  expect(err).toContain('npx -y mcp-contract record');
});

describe('check', () => {
  it('compiles the policy against its contracts and prints who reaches what', async () => {
    expect(await main(['check', POLICY])).toBe(0);
    expect(out).toContain('ok  2 roles, 2 permissions, 1 server, 3 capabilities');
    expect(out).toMatch(/bundle {2}sha256:[0-9a-f]{64}/u);
    expect(out).toMatch(/reader +cases +get_case +cases:read/u);
    expect(out).toMatch(/editor +cases +update_case +cases:write +needs approval/u);
    expect(out).not.toMatch(/close_case +cases/u);
  });

  it('prints the same bundle id every time for the same inputs', async () => {
    await main(['check', POLICY]);
    const first = /sha256:\w+/u.exec(out)?.[0];

    out = '';
    await main(['check', POLICY]);

    expect(/sha256:\w+/u.exec(out)?.[0]).toBe(first);
  });

  it('fails on a capability no role can reach, naming it', async () => {
    const policy = file('unreachable.json', {
      ...DOCUMENT,
      servers: { cases: { tools: { get_case: 'cases:read', update_case: 'cases:admin' } } },
    });

    await expect(main(['check', policy])).rejects.toThrow(
      "Policy server 'cases' tools 'update_case' requires 'cases:admin', but no role grants it.",
    );
  });

  it('fails on a priced capability the contract never recorded', async () => {
    const policy = file('unrecorded.json', {
      ...DOCUMENT,
      servers: { cases: { tools: { get_case: 'cases:read', delete_case: 'cases:write' } } },
    });

    expect(await main(['check', policy])).toBe(1);
    expect(err).toContain("'delete_case' is priced, but the contract for 'cases' has no record of it");
  });

  it('fails when a priced server has no contract at all', async () => {
    expect(await main(['check', POLICY, '--contracts', join(dir, 'nowhere')])).toBe(1);
    expect(err).toContain("The policy prices 'cases', but no contract was given for it.");
  });

  it('warns about capabilities nobody can reach yet, without failing', async () => {
    const policy = file('partial.json', {
      ...DOCUMENT,
      servers: { cases: { tools: { get_case: 'cases:read' } } },
    });

    expect(await main(['check', policy])).toBe(0);
    expect(out).toContain(
      "Nobody can reach these on 'cases' until the policy prices them (or says false): update_case, close_case.",
    );
  });

  it('writes the compiled result as JSON for other tools', async () => {
    expect(await main(['check', POLICY, '--json'])).toBe(0);

    const parsed = z
      .object({ ok: z.literal(true), matrix: z.array(z.object({ role: z.string(), label: z.string() })) })
      .parse(JSON.parse(out));

    expect(parsed.matrix).toContainEqual(expect.objectContaining({ role: 'reader', label: 'get_case' }));
  });

  it('reads a policy from a module whose default export is the document', async () => {
    const path = join(dir, 'policy.mjs');
    // A module may leave an optional field undefined, which JSON cannot say.
    writeFileSync(path, `export default { ...${JSON.stringify(DOCUMENT)}, boundaries: undefined };\n`);

    expect(await main(['check', path, '--contracts', join(dir, 'contracts')])).toBe(0);
    expect(out).toContain('ok  2 roles');
  });
});

describe('explain', () => {
  it('names every rule that matched, and what each capability comes to', async () => {
    expect(await main(['explain', POLICY, '--identity', ALICE])).toBe(0);
    expect(out).toContain('staff  domain=acme.com -> reader');
    expect(out).toContain('alice  issuer=https://auth.acme.com and email=alice@acme.com -> editor');
    expect(out).toMatch(/cases +get_case +allow/u);
    expect(out).toMatch(/cases +update_case +require-approval/u);
    expect(out).toMatch(/cases +close_case +deny \(disabled\)/u);
  });

  it('matches the part before the @ exactly, and the domain in any case', async () => {
    expect(await main(['explain', POLICY, '--identity', SHOUTY_ALICE])).toBe(0);
    expect(out).toContain('staff  domain=acme.com -> reader');
    expect(out).not.toContain('alice  issuer');
  });

  it('shows a caller who matched nothing holding nothing', async () => {
    expect(await main(['explain', POLICY, '--identity', STRANGER])).toBe(0);
    expect(out).toContain('none, so this caller holds nothing');
    expect(out).toMatch(/cases +get_case +deny \(no-permission\)/u);
  });

  it('points at the deny rule when one empties the grant', async () => {
    expect(await main(['explain', POLICY, '--identity', GONE])).toBe(0);
    expect(out).toContain('Rule gone denies, which empties the grant whatever else matched.');
    expect(out).toMatch(/cases +get_case +deny \(denied-by-rule\)/u);
  });

  it('lists what a role reaches and which rules give it', async () => {
    expect(await main(['explain', POLICY, '--role', 'editor'])).toBe(0);
    expect(out).toMatch(/cases +update_case +cases:write +needs approval/u);
    expect(out).toContain('alice  issuer=https://auth.acme.com and email=alice@acme.com');
  });

  it('refuses a role the policy does not have', async () => {
    expect(await main(['explain', POLICY, '--role', 'admin'])).toBe(1);
    expect(err).toContain("There is no role 'admin'. Roles: reader, editor.");
  });
});

/** A tests file holding one case for alice. */
const expectations = (name: string, expect: Record<string, string>) =>
  file(`${name}.tests.json`, {
    tests: [
      {
        name: 'alice edits with approval',
        identity: {
          iss: 'https://auth.acme.com',
          sub: 'auth0|alice',
          email: 'alice@acme.com',
          email_verified: true,
        },
        expect,
      },
    ],
  });

describe('an identity file', () => {
  it('reads the client as the verifier does: client, then client_id, then azp', () => {
    const base = { iss: 'https://auth.acme.com', sub: 'auth0|alice' };

    expect(identityFrom({ ...base, azp: 'triage-bot' }).client).toBe('triage-bot');
    expect(identityFrom({ ...base, client_id: 'chat', azp: 'triage-bot' }).client).toBe('chat');
    expect(identityFrom({ ...base, client: 'ide', client_id: 'chat' }).client).toBe('ide');
    expect(identityFrom(base).client).toBeUndefined();
  });
});

describe('test', () => {
  it('passes when every person reaches what was written down', async () => {
    const tests = expectations('pass', {
      'cases/get_case': 'allow',
      'cases/update_case': 'require-approval',
      'cases/close_case': 'deny',
    });

    expect(await main(['test', POLICY, '--tests', tests])).toBe(0);
    expect(out).toContain('✓ alice edits with approval');
    expect(out).toContain('1 passed, 0 failed');
  });

  it('fails naming the capability, the expectation and why it came out otherwise', async () => {
    const tests = expectations('fail', { 'cases/close_case': 'allow' });

    expect(await main(['test', POLICY, '--tests', tests])).toBe(1);
    expect(out).toContain('cases/close_case  expected allow, got deny (disabled)');
  });

  it('writes results as JSON', async () => {
    const tests = expectations('json', { 'cases/get_case': 'deny' });

    expect(await main(['test', POLICY, '--tests', tests, '--json'])).toBe(1);
    expect(JSON.parse(out)).toMatchObject([
      { failures: [{ capability: 'cases/get_case', expected: 'deny' }] },
    ]);
  });

  it('refuses a tests file of the wrong shape', async () => {
    await expect(main(['test', POLICY, '--tests', file('bad.tests.json', { tests: [{}] })])).rejects.toThrow(
      'A tests file is',
    );
  });
});

describe('diff', () => {
  const widened = file('widened.json', {
    ...DOCUMENT,
    rules: [{ id: 'staff', match: { domain: 'acme.com' }, role: 'editor' }, ...DOCUMENT.rules.slice(1)],
  });

  const narrowed = file('narrowed.json', { ...DOCUMENT, rules: DOCUMENT.rules.slice(1) });

  it('names who gains access, and fails --no-new-access', async () => {
    expect(await main(['diff', widened, '--base', POLICY, '--no-new-access'])).toBe(1);
    expect(out).toContain('expanded');
    expect(out).toContain('cases/update_case  deny -> require-approval');
    expect(out).toContain('Policy decisions only');
  });

  it('passes --no-new-access when access only narrows', async () => {
    expect(await main(['diff', narrowed, '--base', POLICY, '--no-new-access'])).toBe(0);
    expect(out).toContain('restricted');
    expect(out).toContain('cases/get_case  allow -> deny');
  });

  it('reports without failing when --no-new-access was not asked for', async () => {
    expect(await main(['diff', widened, '--base', POLICY])).toBe(0);
  });

  it('writes a PR comment, SARIF and JSON', async () => {
    await main(['diff', widened, '--base', POLICY, '--format', 'markdown']);
    expect(out).toContain('### mcp-authz: access widens');
    expect(out).toContain('| gain | `cases/update_case` | deny | require-approval |');

    out = '';
    await main(['diff', widened, '--base', POLICY, '--format', 'sarif', '--no-new-access']);
    expect(JSON.parse(out)).toMatchObject({
      version: '2.1.0',
      runs: [{ results: [{ ruleId: 'new-access', level: 'error' }] }],
    });

    out = '';
    await main(['diff', widened, '--base', POLICY, '--format', 'json']);
    expect(JSON.parse(out)).toMatchObject({ status: 'expanded', exhaustive: true });
  });

  it('refuses an unknown format, and a diff with no base', async () => {
    expect(await main(['diff', widened, '--base', POLICY, '--format', 'html'])).toBe(1);
    expect(await main(['diff', widened])).toBe(1);
    expect(err).toContain('diff needs --base');
  });

  it('fails when either side does not compile', async () => {
    const broken = file('broken.json', {
      ...DOCUMENT,
      servers: { cases: { tools: { nope: 'cases:read' } } },
    });

    expect(await main(['diff', broken, '--base', POLICY])).toBe(1);
    expect(err).toContain('The policy does not compile');
    expect(await main(['diff', POLICY, '--base', broken])).toBe(1);
    expect(err).toContain('The base policy does not compile');
  });

  it('compares against the same policy at a git ref', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'mcp-authz-git-'));

    const git = (...args: Array<string>) =>
      execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], {
        cwd: repo,
        stdio: 'ignore',
      });

    const policy = join(repo, 'policy.json');

    mkdirSync(join(repo, 'contracts'));
    writeFileSync(
      join(repo, 'contracts', 'cases.schema.json'),
      JSON.stringify({ 'x-mcp-contract-tools': CASES }),
    );
    writeFileSync(policy, JSON.stringify(DOCUMENT));
    git('init', '-q');
    git('add', '.');
    git('commit', '-qm', 'base');
    writeFileSync(policy, JSON.stringify({ ...DOCUMENT, rules: DOCUMENT.rules.slice(1) }));

    expect(await main(['diff', policy, '--base', 'HEAD', '--no-new-access'])).toBe(0);
    expect(out).toContain('restricted');
    await expect(main(['diff', policy, '--base', 'no-such-ref'])).rejects.toThrow('Could not read');
  });

  it('compares a TypeScript policy against itself at a git ref, and leaves no copy behind', async () => {
    const repo = mkdtempSync(join(tmpdir(), 'mcp-authz-git-'));

    const git = (...args: Array<string>) =>
      execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.com', ...args], {
        cwd: repo,
        stdio: 'ignore',
      });

    const policy = join(repo, 'policy.ts');

    mkdirSync(join(repo, 'contracts'));
    writeFileSync(
      join(repo, 'contracts', 'cases.schema.json'),
      JSON.stringify({ 'x-mcp-contract-tools': CASES }),
    );
    writeFileSync(policy, `export default ${JSON.stringify(DOCUMENT)};\n`);
    git('init', '-q');
    git('add', '.');
    git('commit', '-qm', 'base');
    writeFileSync(
      policy,
      `export default ${JSON.stringify({ ...DOCUMENT, rules: DOCUMENT.rules.slice(1) })};\n`,
    );

    expect(await main(['diff', policy, '--base', 'HEAD', '--no-new-access'])).toBe(0);
    expect(out).toContain('restricted');
    expect(readdirSync(repo).toSorted()).toEqual(['.git', 'contracts', 'policy.ts']);

    // Its roles would load as they are now, so the diff could miss new access.
    writeFileSync(
      policy,
      `import roles from './roles.ts';\nexport default { ...${JSON.stringify(DOCUMENT)}, roles };\n`,
    );
    git('commit', '-qam', 'roles in their own file');

    await expect(main(['diff', policy, '--base', 'HEAD'])).rejects.toThrow(
      'imports ./roles.ts, which diff --base <ref> cannot read as it was at HEAD',
    );

    writeFileSync(
      policy,
      `import { roles } from '@acme/roles';\nexport default { ...${JSON.stringify(DOCUMENT)}, roles };\n`,
    );
    git('commit', '-qam', 'roles from a workspace package');

    await expect(main(['diff', policy, '--base', 'HEAD'])).rejects.toThrow('imports @acme/roles');
  });
});

/** A deployment config file trusting one issuer. */
const deployment = (name: string, issuer: string) =>
  file(`${name}.config.json`, {
    url: 'https://mcp.acme.com/mcp',
    login: { provider: 'oidc', issuer },
    servers: { cases: { url: 'https://cases.acme.com/mcp', bearer: { $env: 'CASES_TOKEN' } } },
  });

describe('diff with deployment configs', () => {
  const before = deployment('before', 'https://auth.acme.com');
  const after = deployment('after', 'https://login.elsewhere.com');

  it('lists what moved, and fails --no-trust-boundary-changes on a new issuer', async () => {
    expect(
      await main([
        'diff',
        POLICY,
        '--base',
        POLICY,
        '--config',
        after,
        '--base-config',
        before,
        '--no-trust-boundary-changes',
      ]),
    ).toBe(1);
    expect(out).toContain(
      'login.issuer: https://auth.acme.com -> https://login.elsewhere.com  [trust boundary]',
    );
  });

  it('passes when the deployment is the same', async () => {
    expect(
      await main([
        'diff',
        POLICY,
        '--base',
        POLICY,
        '--config',
        before,
        '--base-config',
        before,
        '--no-trust-boundary-changes',
      ]),
    ).toBe(0);
  });

  it('needs both configs', async () => {
    await expect(main(['diff', POLICY, '--base', POLICY, '--config', after])).rejects.toThrow(
      'needs both --config and --base-config',
    );
  });

  it('refuses the trust-boundary gate with no configs to compare, rather than pass it unchecked', async () => {
    expect(await main(['diff', POLICY, '--base', POLICY, '--no-trust-boundary-changes'])).toBe(1);
    expect(err).toContain('--no-trust-boundary-changes needs --config and --base-config');
    expect(out).toBe('');
  });
});

describe('serve', () => {
  it('needs a config to serve', async () => {
    await expect(main(['serve'])).rejects.toThrow('No deployment config');
  });

  it('refuses a deployment with a credential written into it, before it listens', async () => {
    const config = file('literal.config.json', {
      url: 'https://mcp.acme.com/mcp',
      policy: 'policy.json',
      login: { provider: 'oidc', issuer: 'https://auth.acme.com' },
      servers: { cases: { url: 'https://cases.acme.com/mcp', bearer: 'sk-live' } },
    });

    await expect(main(['serve', config])).rejects.toThrow("servers.cases.bearer must be env('NAME')");
  });

  it('refuses a policy that does not compile', async () => {
    const config = file('broken-serve.config.json', {
      url: 'https://mcp.acme.com/mcp',
      policy: 'broken.json',
      login: { provider: 'oidc', issuer: 'https://auth.acme.com' },
      servers: {},
    });

    file('broken.json', { ...DOCUMENT, servers: { cases: { tools: { nope: 'cases:read' } } } });
    expect(await main(['serve', config])).toBe(1);
  });

  it('reads mcp-authz.policy.ts beside the config when the config names no policy', async () => {
    const home = mkdtempSync(join(tmpdir(), 'mcp-authz-serve-'));
    const config = join(home, 'mcp-authz.config.json');

    writeFileSync(
      config,
      JSON.stringify({
        url: 'https://mcp.acme.com/mcp',
        login: { provider: 'oidc', issuer: 'https://auth.acme.com' },
        servers: {},
      }),
    );
    writeFileSync(
      join(home, 'mcp-authz.policy.ts'),
      `export default ${JSON.stringify({ ...DOCUMENT, servers: { typed: { tools: { get_case: 'cases:read' } } } })};\n`,
    );

    expect(await main(['serve', config])).toBe(1);
    expect(err).toContain("The policy prices 'typed', but no contract was given for it.");
  });
});
