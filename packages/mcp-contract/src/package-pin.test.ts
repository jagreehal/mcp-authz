import { chmodSync, mkdtempSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  npmSettings,
  npmViewFor,
  npxPackage,
  pinMismatch,
  resolvePackage,
  stableVersions,
} from './package-pin';

describe('the package npx runs', () => {
  it('does not mistake an npm option value for the server package', () => {
    expect(npxPackage('npx', ['--loglevel', 'silent', '-y', 'cases-mcp'])).toEqual({
      index: 3,
      name: 'cases-mcp',
      range: undefined,
    });
  });

  it('finds the spec after npx flags, scoped or not, with or without a version', () => {
    expect(npxPackage('npx', ['-y', '@acme/cases-mcp@^1.2', '--port', '1'])).toEqual({
      index: 1,
      name: '@acme/cases-mcp',
      range: '^1.2',
    });
    expect(npxPackage('/usr/local/bin/npx.cmd', ['--yes', '--', 'cases-mcp'])).toEqual({
      index: 2,
      name: 'cases-mcp',
      range: undefined,
    });
  });

  it('pins after options it knows, and leaves the server unpinned after one it does not', () => {
    expect(
      npxPackage('npx', ['--registry=https://npm.acme.test', '--prefer-offline', 'cases-mcp'])?.name,
    ).toBe('cases-mcp');
    expect(npxPackage('npx', ['--some-new-option', 'value', 'cases-mcp'])).toBeUndefined();
  });

  it('carries the npm settings npx launches with to the metadata lookup', () => {
    expect(
      npmSettings('npx', [
        '--registry',
        'https://npm.acme.test',
        '--cache=/c',
        '-y',
        'cases-mcp',
        '--port',
        '1',
      ]),
    ).toEqual(['--registry=https://npm.acme.test', '--cache=/c']);
    expect(npmSettings('node', ['server.js'])).toEqual([]);
  });

  it('leaves alone what it cannot pin: another runner, -p, a path or a URL', () => {
    expect(npxPackage('uvx', ['cases-mcp'])).toBeUndefined();
    expect(npxPackage('npx', ['-p', 'cases-mcp', 'cases'])).toBeUndefined();
    expect(npxPackage('npx', ['./server.js'])).toBeUndefined();
    expect(npxPackage('npx', ['https://example.com/x.tgz'])).toBeUndefined();
  });
});

// npm view's answer when a range matches two releases.
const twoMatches = async () =>
  JSON.stringify([
    { name: 'cases-mcp', version: '1.2.0', 'dist.integrity': 'sha512-old' },
    { name: 'cases-mcp', version: '1.2.3', 'dist.integrity': 'sha512-a' },
  ]);

describe('resolving and holding to a pin', () => {
  const pin = { name: 'cases-mcp', version: '1.2.3', integrity: 'sha512-a' };

  it('takes the newest version a range matches, as npx does', async () => {
    await expect(resolvePackage('cases-mcp', '^1.2', twoMatches)).resolves.toEqual(pin);
  });

  it('lists stable releases only', async () => {
    await expect(stableVersions('x', async () => '["1.0.0","1.1.0-beta.1","1.1.0"]')).resolves.toEqual([
      '1.0.0',
      '1.1.0',
    ]);
  });

  it('says why a config no longer runs the approved package', () => {
    expect(pinMismatch({ command: 'npx', args: ['-y', 'cases-mcp@1.2.3'] }, pin)).toBeUndefined();
    expect(pinMismatch({ command: 'npx', args: ['-y', 'cases-mcp@1.3.0'] }, pin)).toBe(
      'it runs cases-mcp@1.3.0, but the record approved cases-mcp@1.2.3',
    );
    expect(pinMismatch({ command: 'npx', args: ['-y', 'cases-mcp'] }, pin)).toContain('cases-mcp@latest');
    expect(pinMismatch({ command: 'node', args: ['server.js'] }, pin)).toBe(
      'it runs node, not the package cases-mcp@1.2.3 the record approved',
    );
  });
});

// An npm on PATH that answers with where it ran and what it was given.
describe.skipIf(process.platform === 'win32')('npm view', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("runs where the server runs, with the server's env, so its .npmrc and registry apply", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'mcp-contract-npm-')));
    const npm = join(dir, 'npm');
    writeFileSync(
      npm,
      '#!/usr/bin/env node\nconsole.log(JSON.stringify([process.cwd(), process.env.npm_config_registry, process.env.COREPACK_ENABLE_STRICT]))\n',
    );
    chmodSync(npm, 0o755);
    vi.stubEnv('PATH', `${dir}${delimiter}${process.env.PATH ?? ''}`);

    const view = npmViewFor({ cwd: dir, env: { npm_config_registry: 'https://npm.acme.test' } });

    expect(JSON.parse(await view(['x']))).toEqual([dir, 'https://npm.acme.test', '0']);
  });

  it("passes the launch command's npm settings on the command line", async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'mcp-contract-npm-')));
    const npm = join(dir, 'npm');
    writeFileSync(npm, '#!/usr/bin/env node\nconsole.log(JSON.stringify(process.argv.slice(2)))\n');
    chmodSync(npm, 0o755);
    vi.stubEnv('PATH', `${dir}${delimiter}${process.env.PATH ?? ''}`);

    const view = npmViewFor({ settings: ['--registry=https://npm.acme.test'] });

    expect(JSON.parse(await view(['cases-mcp', 'version']))).toEqual([
      'view',
      'cases-mcp',
      'version',
      '--registry=https://npm.acme.test',
      '--json',
    ]);
  });
});
