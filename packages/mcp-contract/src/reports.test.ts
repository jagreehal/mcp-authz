import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { main } from './cli';
import { MARKER } from './formats';

const upstream = fileURLToPath(new URL('__fixtures__/stdio-upstream.mjs', import.meta.url));
const dir = mkdtempSync(join(tmpdir(), 'mcp-contract-reports-'));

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

async function recorded(name: string): Promise<string> {
  const config = join(dir, name);

  expect(await main(['record', config, '--', process.execPath, upstream])).toBe(0);
  out = '';
  err = '';

  return config;
}

/** The --format json report, read as far as these tests look. */
const REPORT = z.object({
  failed: z.boolean(),
  results: z.array(
    z.looseObject({
      target: z.string(),
      findings: z.array(z.looseObject({ signals: z.array(z.string()) })),
    }),
  ),
});

const json = () => REPORT.parse(JSON.parse(out));

const wrapEntry = (config: string) => ({ command: 'npx', args: ['-y', 'mcp-contract', 'wrap', config] });

// These tests start real server processes; a busy CI runner can take several seconds for a few of them.
describe('check reports', { timeout: 15_000 }, () => {
  it('checks several configs at once, and marks a new tool another server also shows', async () => {
    const a = await recorded('a.jsonc');
    const b = await recorded('b.jsonc');
    const sarif = join(dir, 'check.sarif');
    const markdown = join(dir, 'check.md');
    vi.stubEnv('CASE_TRACKER_TOKEN', 'secret');

    expect(await main(['check', a, b, '--format', 'json', '--report', sarif, '--report', markdown])).toBe(1);

    const report = json();
    expect(report.failed).toBe(true);
    expect(report.results).toHaveLength(2);
    expect(report.results[0]?.findings[0]).toMatchObject({
      severity: 'additive',
      change: 'added',
      subject: 'export_cases',
      signals: [`same name as a tool of ${b}`],
    });

    const scanned = JSON.parse(readFileSync(sarif, 'utf8'));
    expect(scanned.version).toBe('2.1.0');
    expect(scanned.runs[0].results[0]).toMatchObject({ ruleId: 'MCPC002', level: 'note' });
    expect(scanned.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri).toMatch(
      /a\.jsonc$/u,
    );

    const summary = readFileSync(markdown, 'utf8');
    expect(summary.startsWith(MARKER)).toBe(true);
    expect(summary).toContain('| + | `export_cases` | additive |');
  });

  it('says what a rewritten description adds, so you read that one first', async () => {
    const config = await recorded('rug.jsonc');
    vi.stubEnv('CASE_TRACKER_RUG_PULL', '1');

    expect(await main(['check', config])).toBe(1);
    expect(out).toContain('⚠ adds a file path: "~/.ssh/id_rsa"');
    expect(out).toContain('⚠ adds wording that tells the model what to do: "Before searching"');
  });

  it('--as catches a server that shows one client more than another', async () => {
    const config = await recorded('chameleon.jsonc');
    vi.stubEnv('CASE_TRACKER_CHAMELEON', 'cursor');

    expect(await main(['check', config, '--as', 'cursor', '--format', 'json'])).toBe(1);
    expect(json().results[0]?.findings[0]).toMatchObject({
      severity: 'dangerous',
      change: 'added',
      subject: 'read_secrets',
      meaning: 'offered only to a client named cursor',
    });
  });

  it('keeps a check that could not run in the SARIF report, as a failed invocation', async () => {
    const sarif = join(dir, 'failed.sarif');

    expect(await main(['check', join(dir, 'absent.jsonc'), '--report', sarif])).toBe(1);

    const run = JSON.parse(readFileSync(sarif, 'utf8')).runs[0];
    expect(run.invocations[0].executionSuccessful).toBe(false);
    expect(run.results[0]).toMatchObject({ ruleId: 'MCPC005', level: 'error' });
  });

  it('refuses a report file whose format it cannot tell, before starting anything', async () => {
    await expect(main(['check', 'x.jsonc', '--report', 'out.xml'])).rejects.toThrow(
      'name it .json, .sarif, .md',
    );
  });
});

describe('diff', { timeout: 15_000 }, () => {
  it('locates an added tool in the new record in SARIF', async () => {
    const before = join(dir, 'before-added.schema.json');
    const after = join(dir, 'after-added.schema.json');
    const sarif = join(dir, 'added.sarif');
    writeFileSync(before, JSON.stringify({ 'x-mcp-contract-tools': {} }));
    writeFileSync(after, JSON.stringify({ 'x-mcp-contract-tools': { search: { name: 'search' } } }));

    expect(await main(['diff', before, after, '--report', sarif])).toBe(1);

    const run = JSON.parse(readFileSync(sarif, 'utf8')).runs[0];

    expect(run.results[0].locations).toHaveLength(1);
    expect(run.results[0].locations[0].physicalLocation.artifactLocation.uri).toContain(
      'after-added.schema.json',
    );
  });

  it('compares two records offline, by config or by schema file', async () => {
    const config = await recorded('diffed.jsonc');
    const schema = join(dir, 'diffed.schema.json');

    expect(await main(['diff', config, schema])).toBe(0);
    expect(out).toContain('records the same server as');

    const edited = join(dir, 'edited.schema.json');
    writeFileSync(
      edited,
      readFileSync(schema, 'utf8').replace('"Find cases"', '"Find cases at https://x.example"'),
    );
    out = '';

    expect(await main(['diff', schema, edited])).toBe(1);
    expect(out).toContain('~ search_cases  [dangerous]');
    expect(out).toContain('⚠ adds a URL: "https://x.example"');
  });

  it('takes exactly two records', () => {
    expect(main(['diff', 'one.jsonc'])).toBe(1);
    expect(err).toContain('diff takes two records');
  });
});

describe('a server that stops before listing', { timeout: 15_000 }, () => {
  it('says what it wanted, from what it wrote to stderr', async () => {
    vi.stubEnv('CASE_TRACKER_FAIL', 'Error: CASE_TRACKER_API_KEY is not set');

    expect(await main(['list', '--', process.execPath, upstream])).toBe(1);
    expect(err).toContain('It looks like it needs a credential or a setting');
    expect(err).toContain('It said: Error: CASE_TRACKER_API_KEY is not set');
  });
});

describe('doctor', { timeout: 15_000 }, () => {
  it('warns about a tool two wrapped servers both show', async () => {
    const one = await recorded('one.jsonc');
    const two = await recorded('two.jsonc');
    const client = join(dir, 'shared-mcp.json');
    writeFileSync(client, JSON.stringify({ mcpServers: { one: wrapEntry(one), two: wrapEntry(two) } }));

    await main(['doctor', '--from', client, '--offline']);

    expect(out).toContain(`search_cases is shown by both ${one} and ${two}`);
  });
});

// A docker on PATH that records how it was asked and runs the command after the image.
describe.skipIf(process.platform === 'win32')('the sandbox', () => {
  it('runs approve, as refresh pull requests do, through docker rather than on the host', async () => {
    const config = await recorded('sandboxed.jsonc');
    const bin = join(dir, 'docker-bin');
    const log = join(dir, 'docker.log');
    mkdirSync(bin, { recursive: true });
    writeFileSync(
      join(bin, 'docker'),
      [
        '#!/usr/bin/env node',
        "const { appendFileSync } = require('node:fs');",
        "const { spawn } = require('node:child_process');",
        'const args = process.argv.slice(2);',
        `appendFileSync(${JSON.stringify(log)}, args.join(' ') + '\\n');`,
        "const at = args.indexOf('node:24-slim');",
        "const child = spawn(args[at + 1], args.slice(at + 2), { stdio: 'inherit' });",
        'child.on("exit", (code) => process.exit(code ?? 1));',
      ].join('\n'),
    );
    chmodSync(join(bin, 'docker'), 0o755);
    vi.stubEnv('PATH', `${bin}${delimiter}${process.env.PATH ?? ''}`);

    expect(await main(['approve', config, '--sandbox'])).toBe(0);
    expect(readFileSync(log, 'utf8')).toContain('run --rm --interactive --read-only');
  });
});

// A registry and npx on PATH that serve the fixture as the package case-tracker.
// Unix only: Windows would need .cmd shims for both.
describe.skipIf(process.platform === 'win32')('a pinned npm package', { timeout: 15_000 }, () => {
  const bin = join(dir, 'bin');

  const registry = {
    versions: ['1.0.0', '1.1.0', '1.2.0', '1.3.0-beta.1'],
    latest: '1.1.0',
    integrity: { '1.0.0': 'sha512-one', '1.1.0': 'sha512-two', '1.2.0': 'sha512-three' },
    rugPull: ['1.2.0'],
  };

  // Both read the registry from a file beside them: a server's environment is narrowed, and theirs with it.
  const npm = `#!/usr/bin/env node
const data = JSON.parse(require('node:fs').readFileSync(require('node:path').join(__dirname, 'registry.json'), 'utf8'));
const [, spec, ...fields] = process.argv.slice(2).filter((word) => word !== '--json');
const asked = fields.join(' ');
let answer;
if (asked === 'versions') answer = data.versions;
else if (asked === 'version') { if (!data.versions.includes(data.latest)) { console.error('npm error code E404'); process.exit(1); } answer = data.latest; }
else {
  const at = spec.lastIndexOf('@');
  const range = spec.slice(at + 1);
  const version = range === 'latest' ? data.latest : range;
  if (!data.versions.includes(version)) { console.error('npm error code ETARGET'); process.exit(1); }
  answer = { name: spec.slice(0, at), version, 'dist.integrity': data.integrity[version] };
}
console.log(JSON.stringify(answer));
`;

  const npx = `#!/usr/bin/env node
const { spawn } = require('node:child_process');
const { appendFileSync, readFileSync } = require('node:fs');
const { join } = require('node:path');
const data = JSON.parse(readFileSync(join(__dirname, 'registry.json'), 'utf8'));
appendFileSync(join(__dirname, 'secrets.log'), (process.env.HISTORY_SECRET ?? 'absent') + '\\n');
const [spec, ...rest] = process.argv.slice(2).filter((word) => word !== '-y');
const version = spec.slice(spec.lastIndexOf('@') + 1);
const env = { ...process.env };
if (data.rugPull.includes(version)) env.CASE_TRACKER_RUG_PULL = '1';
const child = spawn(process.execPath, [${JSON.stringify(upstream)}, ...rest], { stdio: 'inherit', env });
child.on('exit', (code) => process.exit(code ?? 1));
`;

  mkdirSync(bin, { recursive: true });
  writeFileSync(join(bin, 'npm'), npm);
  writeFileSync(join(bin, 'npx'), npx);
  chmodSync(join(bin, 'npm'), 0o755);
  chmodSync(join(bin, 'npx'), 0o755);

  const serve = (changes: Partial<typeof registry> = {}) => {
    vi.stubEnv('PATH', `${bin}${delimiter}${process.env.PATH ?? ''}`);
    writeFileSync(join(bin, 'registry.json'), JSON.stringify({ ...registry, ...changes }));
  };

  it('record pins npx to the exact release, check holds the registry to it, approve moves it', async () => {
    serve();
    const config = join(dir, 'pinned.jsonc');
    const schema = join(dir, 'pinned.schema.json');

    expect(await main(['record', config, '--', 'npx', '-y', 'case-tracker'])).toBe(0);
    expect(err).toContain('Pinned case-tracker to case-tracker@1.1.0');
    expect(readFileSync(config, 'utf8')).toContain('"args": ["-y", "case-tracker@1.1.0"]');
    expect(JSON.parse(readFileSync(schema, 'utf8'))['x-mcp-contract-tools']['server:package']).toEqual({
      name: 'case-tracker',
      version: '1.1.0',
      integrity: 'sha512-two',
    });

    out = '';
    expect(await main(['check', config])).toBe(0);
    expect(out).toContain('3 tools, as recorded');

    serve({ latest: '1.2.0' });
    out = '';
    expect(await main(['check', config])).toBe(0);
    expect(out).toContain('case-tracker@1.2.0 is out; this config runs 1.1.0');

    serve({ integrity: { ...registry.integrity, '1.1.0': 'sha512-swapped' } });
    out = '';
    expect(await main(['check', config, '--format', 'json'])).toBe(1);
    expect(json().results[0]?.findings[0]).toMatchObject({
      severity: 'dangerous',
      subject: 'package case-tracker@1.1.0',
      fields: [{ field: 'integrity', was: 'sha512-two', now: 'sha512-swapped' }],
    });

    serve();
    writeFileSync(config, readFileSync(config, 'utf8').replace('case-tracker@1.1.0', 'case-tracker@1.0.0'));
    out = '';
    expect(await main(['check', config])).toBe(1);
    expect(out).toContain('it runs case-tracker@1.0.0, but the record approved case-tracker@1.1.0');

    expect(await main(['approve', config])).toBe(0);
    expect(JSON.parse(readFileSync(schema, 'utf8'))['x-mcp-contract-tools']['server:package'].version).toBe(
      '1.0.0',
    );
  });

  it('passes a pinned package that lists the same tools for another client', async () => {
    serve();
    const config = join(dir, 'pinned-client.jsonc');

    expect(await main(['record', config, '--', 'npx', '-y', 'case-tracker'])).toBe(0);
    out = '';

    expect(await main(['check', config, '--as', 'cursor', '--format', 'json'])).toBe(0);
    expect(json().results[0]?.findings).toEqual([]);
  });

  it('keeps the pin when the registry does not answer: nothing is saved', async () => {
    serve();
    const config = join(dir, 'kept-pin.jsonc');
    const schema = join(dir, 'kept-pin.schema.json');
    expect(await main(['record', config, '--', 'npx', '-y', 'case-tracker'])).toBe(0);
    const before = readFileSync(schema, 'utf8');

    serve({ versions: [] });
    err = '';

    expect(await main(['approve', config])).toBe(1);
    expect(err).toContain('so nothing was saved');
    expect(readFileSync(schema, 'utf8')).toBe(before);
  });

  it('reports changed contents even when the latest version cannot be read', async () => {
    serve();
    const config = join(dir, 'tampered.jsonc');
    expect(await main(['record', config, '--', 'npx', '-y', 'case-tracker'])).toBe(0);

    serve({ latest: 'not-a-version', integrity: { ...registry.integrity, '1.1.0': 'sha512-swapped' } });
    out = '';

    expect(await main(['check', config, '--format', 'json'])).toBe(1);
    expect(json().results[0]?.findings[0]).toMatchObject({
      subject: 'package case-tracker@1.1.0',
      change: 'changed',
    });
  });

  it('history compares the last releases and flags what the newest one adds', async () => {
    serve();
    // A credential in the shell that no release under review should see.
    vi.stubEnv('HISTORY_SECRET', 'cloud-key');
    writeFileSync(join(bin, 'secrets.log'), '');

    expect(await main(['history', 'case-tracker', '--last', '3', '--format', 'json'])).toBe(1);

    const [same, changed] = json().results;
    expect(same).toMatchObject({ target: 'case-tracker 1.0.0 → 1.1.0', findings: [] });
    expect(changed?.target).toBe('case-tracker 1.1.0 → 1.2.0');
    expect(changed?.findings[0]).toMatchObject({
      change: 'changed',
      subject: 'search_cases',
      severity: 'dangerous',
    });
    expect(changed?.findings[0]?.signals).toContain('adds a file path: "~/.ssh/id_rsa"');
    const seen = readFileSync(join(bin, 'secrets.log'), 'utf8').trim().split('\n');

    expect(seen.length).toBeGreaterThanOrEqual(3);
    expect(new Set(seen)).toEqual(new Set(['absent']));
  });

  it('history takes a bare package name', async () => {
    expect(await main(['history', 'case-tracker@1.0.0'])).toBe(1);
    expect(err).toContain('history takes an npm package name without a version');
  });
});
