import { existsSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { z } from 'zod';
import { parseJsonc } from './wrap-config';

/**
 * The MCP servers a project already gives its editor or agent, read so `init`
 * can put `wrap` in front of them and `doctor` can say which still run bare.
 * Project files come before the machine-wide Claude Desktop config, so a
 * project's list wins.
 */

const ENTRY = z.object({
  command: z.string().optional(),
  args: z.array(z.string()).optional(),
  env: z.record(z.string(), z.string()).optional(),
  url: z.string().optional(),
});

// Only the servers are read; a client keeps much else in the same file.
const CONFIG = z.object({
  mcpServers: z.record(z.string(), z.unknown()).optional(),
  servers: z.record(z.string(), z.unknown()).optional(),
});

/** One server as the client config gives it, or why it cannot be read. */
export type ServerEntry = z.infer<typeof ENTRY> & { problem?: string };

/** What to do about one server. */
export type Plan =
  | { kind: 'wrapped'; config: string }
  | { kind: 'stdio'; command: string; args: Array<string>; env: Record<string, string> }
  | { kind: 'remote'; url: string }
  | { kind: 'skip'; why: string };

export function clientConfigCandidates(
  cwd = process.cwd(),
  platform = process.platform,
  home = homedir(),
): Array<string> {
  const project = ['.mcp.json', join('.cursor', 'mcp.json'), join('.vscode', 'mcp.json')].map((p) =>
    join(cwd, p),
  );

  return [...project, join(desktopDir(platform, home), 'Claude', 'claude_desktop_config.json')];
}

function desktopDir(platform: NodeJS.Platform, home: string): string {
  if (platform === 'darwin') {
    return join(home, 'Library', 'Application Support');
  }

  if (platform === 'win32') {
    return process.env.APPDATA ?? join(home, 'AppData', 'Roaming');
  }

  return process.env.XDG_CONFIG_HOME ?? join(home, '.config');
}

/** The file named, or the first candidate that exists. */
export function findClientConfig(from?: string): string | undefined {
  if (from !== undefined) {
    return from;
  }

  return clientConfigCandidates().find((path) => existsSync(path));
}

/** `mcpServers` (Claude, Cursor) or `servers` (VS Code), by name. */
export function readServers(path: string): Map<string, ServerEntry> {
  let config: unknown;

  try {
    config = parseJsonc(readFileSync(path, 'utf8'));
  } catch (error) {
    const missing = error instanceof Error && 'code' in error && error.code === 'ENOENT';

    throw new Error(
      `${path}: cannot read it as an MCP client config (${missing ? 'no such file' : String(error)}).`,
      {
        cause: error,
      },
    );
  }

  const parsed = CONFIG.safeParse(config);

  if (!parsed.success) {
    throw new Error(`${path}: not an MCP client config (${z.prettifyError(parsed.error)}).`);
  }

  // Both, so a file that has each is read whole.
  const { servers = {}, mcpServers = {} } = parsed.data;

  const read = new Map(
    Object.entries({ ...servers, ...mcpServers }).map(([name, value]) => [
      name,
      entryOf(ENTRY.safeParse(value)),
    ]),
  );

  // Which of two same-named entries a client runs is the client's business, so neither is touched.
  for (const name of Object.keys(servers).filter((n) => Object.hasOwn(mcpServers, n))) {
    read.set(name, { problem: 'listed under both mcpServers and servers; keep one' });
  }

  return read;
}

/** The entry, or what is wrong with it, so one bad entry skips that server and not the file. */
function entryOf(entry: ReturnType<typeof ENTRY.safeParse>): ServerEntry {
  if (entry.success) {
    return entry.data;
  }

  const fields = entry.error.issues.map((issue) => issue.path.join('.') || 'the entry');

  return { problem: `${[...new Set(fields)].join(', ')} is not what a client config holds there` };
}

/** The config file a wrapped entry runs, or undefined for a server run bare. */
export function wrappedConfig(entry: ServerEntry): string | undefined {
  const words = [entry.command ?? '', ...(entry.args ?? [])];

  const at = words.findIndex(
    (word, i) => word === 'wrap' && /(^|\/)mcp-authz(@[^/]*)?$/.test(words[i - 1] ?? ''),
  );

  const config = at === -1 ? undefined : words[at + 1];

  return config === undefined || config.startsWith('-') ? undefined : resolve(config);
}

export function planFor(name: string, entry: ServerEntry): Plan {
  const config = wrappedConfig(entry);

  if (config !== undefined) {
    return { kind: 'wrapped', config };
  }

  if (entry.problem !== undefined) {
    return { kind: 'skip', why: entry.problem };
  }

  if (entry.url !== undefined) {
    return { kind: 'remote', url: entry.url };
  }

  if (entry.command === undefined) {
    return { kind: 'skip', why: 'it has neither a command nor a url' };
  }

  if (!/^[\w.-]+$/.test(name)) {
    return { kind: 'skip', why: 'its name is not a safe file name; rename it in the client config' };
  }

  return { kind: 'stdio', command: entry.command, args: entry.args ?? [], env: expandEnv(entry.env ?? {}) };
}

/**
 * `${VAR}` references filled from this shell, as Claude Code fills them, so
 * a server whose key the config takes from the environment starts with it.
 * Only the `${VAR}` form is filled; `${VAR:-default}` is left as written.
 */
export function expandEnv(env: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(env).map(([key, value]) => [
      key,
      value.replaceAll(/\$\{(\w+)\}/g, (_match, name: string) => process.env[name] ?? ''),
    ]),
  );
}
