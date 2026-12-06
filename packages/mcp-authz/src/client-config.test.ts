import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { clientConfigCandidates, expandEnv, planFor, readServers, wrappedConfig } from './client-config';

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('clientConfigCandidates', () => {
  it("looks in the project first, then in Claude Desktop's place for each platform", () => {
    expect(clientConfigCandidates('/p', 'darwin', '/h')).toEqual([
      join('/p', '.mcp.json'),
      join('/p', '.cursor', 'mcp.json'),
      join('/p', '.vscode', 'mcp.json'),
      join('/h', 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    ]);
    vi.stubEnv('XDG_CONFIG_HOME', '/x');
    expect(clientConfigCandidates('/p', 'linux', '/h').at(-1)).toBe(
      join('/x', 'Claude', 'claude_desktop_config.json'),
    );
    vi.stubEnv('APPDATA', '/a');
    expect(clientConfigCandidates('/p', 'win32', '/h').at(-1)).toBe(
      join('/a', 'Claude', 'claude_desktop_config.json'),
    );
  });
});

describe('readServers', () => {
  const dir = mkdtempSync(join(tmpdir(), 'mcp-authz-client-'));

  it("reads VS Code's servers key, and skips an entry with a field of the wrong type rather than run it changed", () => {
    const path = join(dir, 'vscode.json');

    writeFileSync(
      path,
      JSON.stringify({
        servers: {
          a: { command: 'node', args: ['s.js'], env: { K: 'v' } },
          b: { command: 'node', args: ['s.js', 3] },
        },
      }),
    );

    const servers = readServers(path);

    expect(servers.get('a')).toEqual({ command: 'node', args: ['s.js'], env: { K: 'v' } });
    expect(planFor('b', servers.get('b') ?? {})).toEqual({
      kind: 'skip',
      why: 'args.1 is not what a client config holds there',
    });
  });

  it('skips a name listed in both containers rather than read one entry and rewrite the other', () => {
    const path = join(dir, 'both.json');

    writeFileSync(
      path,
      JSON.stringify({
        mcpServers: { a: { command: 'node', args: ['one.js'] }, b: { command: 'node' } },
        servers: { a: { command: 'node', args: ['two.js'] } },
      }),
    );

    const servers = readServers(path);

    expect(planFor('a', servers.get('a') ?? {})).toEqual({
      kind: 'skip',
      why: 'listed under both mcpServers and servers; keep one',
    });
    expect(servers.get('b')).toEqual({ command: 'node' });
  });

  it('names the file it cannot read', () => {
    expect(() => readServers(join(dir, 'missing.json'))).toThrow(
      'missing.json: cannot read it as an MCP client config (no such file)',
    );
    const bad = join(dir, 'bad.json');

    writeFileSync(bad, '{');
    expect(() => readServers(bad)).toThrow('bad.json: cannot read it as an MCP client config');
  });
});

describe('planFor', () => {
  it('finds the config a wrapped entry runs, however mcp-authz is spelled', () => {
    expect(wrappedConfig({ command: 'npx', args: ['-y', 'mcp-authz@0.8.0', 'wrap', 'a.jsonc'] })).toBe(
      resolve('a.jsonc'),
    );
    expect(wrappedConfig({ command: '/bin/mcp-authz', args: ['wrap', 'b.jsonc'] })).toBe(resolve('b.jsonc'));
    expect(wrappedConfig({ command: 'npx', args: ['mcp-authz', 'wrap', '--deny', 'x'] })).toBeUndefined();
    expect(planFor('a', { command: 'npx', args: ['mcp-authz', 'wrap', 'a.jsonc'] })).toEqual({
      kind: 'wrapped',
      config: resolve('a.jsonc'),
    });
  });

  it('skips what it cannot run or name a file after', () => {
    expect(planFor('a', {})).toEqual({ kind: 'skip', why: 'it has neither a command nor a url' });
    expect(planFor('../a', { command: 'node' })).toMatchObject({ kind: 'skip' });
    expect(planFor('docs', { url: 'https://x/mcp' })).toEqual({ kind: 'remote', url: 'https://x/mcp' });
  });

  it('fills variable references from this shell, as the client would', () => {
    vi.stubEnv('CASES_KEY', 'secret');
    expect(expandEnv({ KEY: `\${CASES_KEY}`, MISSING: `a\${NOPE_NOT_SET}b` })).toEqual({
      KEY: 'secret',
      MISSING: 'ab',
    });
  });
});
