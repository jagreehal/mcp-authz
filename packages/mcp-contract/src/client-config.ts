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

/**
 * A project config sits in the repository, so a clone or a pull request can
 * change what it starts; a user config is one the user wrote.
 */
export type ConfigScope = 'project' | 'user';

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

/** Only Claude Desktop's own file counts as the user's; any other file is treated as one a repository can ship. */
export function configScope(path: string): ConfigScope {
  return resolve(path) === clientConfigCandidates().at(-1) ? 'user' : 'project';
}

/** The file named, or every candidate that exists, since each client reads its own. */
export function findClientConfigs(from?: string): Array<string> {
  if (from !== undefined) {
    return [from];
  }

  return clientConfigCandidates().filter((path) => existsSync(path));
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

const MCP_AUTHZ = /^mcp-contract(@[^/\s]+)?$/;

// Flags that change how a runner installs, never what it runs; `npx -c` runs a shell, so it is not here.
const QUIET_FLAG = /^(-y|--yes|-q|--quiet|--silent)$/;

/**
 * The config file a wrapped entry runs, or undefined for a server run bare.
 * Only the shapes that start mcp-contract itself count: the mcp-contract bin, or a
 * package runner given an mcp-contract package, then `wrap <config>` and nothing else.
 */
export function wrappedConfig(entry: ServerEntry): string | undefined {
  if (entry.command === undefined) {
    return undefined;
  }

  const program = programName(entry.command);

  const args =
    program === 'mcp-contract' ? (entry.args ?? []) : mcpAuthzArgs(runnerCall(program, entry.args ?? []));

  const [verb, config, ...extra] = args ?? [];

  return verb === 'wrap' && config !== undefined && !config.startsWith('-') && extra.length === 0
    ? resolve(config)
    : undefined;
}

/** What a runner passes to mcp-contract, or undefined when it runs something else. */
function mcpAuthzArgs(call: RunnerCall | undefined): Array<string> | undefined {
  if (call === undefined || !call.flags.every((flag) => QUIET_FLAG.test(flag))) {
    return undefined;
  }

  const runs =
    call.packages.length === 0
      ? MCP_AUTHZ.test(call.target ?? '')
      : call.target === 'mcp-contract' && call.packages.some((spec) => MCP_AUTHZ.test(spec));

  return runs ? call.rest : undefined;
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

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'cmd', 'powershell', 'pwsh']);
const SHELL_FLAG = /^(-\w*c|\/c|\/k|-command|-encodedcommand|-enc?)$/i;

// `pnpm exec` is not here: it runs a bin already installed in the project.
const RUNNERS = new Set(['npx', 'bunx', 'uvx', 'pnpm dlx', 'npm exec', 'npm x', 'bun x', 'yarn dlx']);
const PACKAGE_FLAG = /^(-p|--package)$/;
const RUNNER_SHELL_FLAG = /^(-c|--call)(=|$)/;

// The whole specifier names one release: npm `name@1.2.3[-pre][+build]`, or PEP 440
// `name==1.2[.3...]` with optional pre, post, dev and local parts, or `name===anything`.
// Ranges, wildcards and dist-tags all let the registry choose.
const NPM_EXACT = /^(@[\w.-]+\/)?[\w.-]+@\d+\.\d+\.\d+(-[\da-z.-]+)?(\+[\da-z.-]+)?$/i;

const PEP440_EXACT =
  /^[a-z\d][\w.-]*(\[[\w.,-]+\])?(==(\d+!)?\d+(\.\d+)+([-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?\d*)?(-\d+|[-_.]?(post|rev|r)[-_.]?\d*)?([-_.]?dev[-_.]?\d*)?(\+[a-z\d.]+)?|===\S+)$/i;

// Only what a shell would act on; a lone `&` or `|` turns up in URLs and patterns too.
const METACHARACTERS = /;|&&|\|\||`|\$\(|(^|\s)[|<>](\s|$)/;
const NODE_PRELOAD = /(^|\s)(--require|-r|--import|--loader|--experimental-loader)(=|\s|$)/;

const PRELOAD_FLAG = new Map([
  ['node', /^(-r|--require|--import|--loader|--experimental-loader)(=|$)/],
  ['bun', /^(-r|--require|--preload|--import)(=|$)/],
  ['deno', /^(--preload|--require)(=|$)/],
]);

const INLINE_FLAG = new Map([
  ['node', /^(-e|--eval|-p|--print|-pe)(=|$)/],
  ['bun', /^(-e|--eval)(=|$)/],
  ['python', /^-[a-z]*c$/i],
]);

const LOADER_ENV = ['LD_PRELOAD', 'DYLD_INSERT_LIBRARIES', 'PYTHONPATH', 'PYTHONSTARTUP'];

/**
 * Launch patterns worth a look before a project config starts them, one line
 * each: what was found and why it matters. A pattern here is not proof of harm;
 * an ordinary `node server.js` or `npx -y pkg@1.2.3` reports nothing.
 */
export function launchRisks(entry: ServerEntry): Array<string> {
  const env = envRisks(entry.env ?? {});

  if (entry.command === undefined) {
    return env;
  }

  const program = programName(entry.command);
  const args = entry.args ?? [];
  const leading = optionsBeforeTarget(args);
  const call = runnerCall(program, args);

  return [
    ...shellRisk(program, leading),
    ...runnerShellRisk(call),
    ...preloadRisk(program, args, leading),
    ...inlineRisk(program, args, leading),
    ...packageRisk(call),
    ...metacharacterRisk(program, args),
    ...env,
  ];
}

function programName(command: string): string {
  return (
    command
      .replaceAll('\\', '/')
      .split('/')
      .at(-1)
      ?.toLowerCase()
      .replace(/\.(exe|cmd|bat)$/, '') ?? ''
  );
}

/** The interpreter's own options: those before the script, so a script's `-e` is not read as node's. */
function optionsBeforeTarget(args: Array<string>): Array<string> {
  const end = args.findIndex((arg) => !arg.startsWith('-') && !/^\/[a-z]$/i.test(arg));

  return end === -1 ? args : args.slice(0, end);
}

function shellRisk(program: string, leading: Array<string>): Array<string> {
  const flag = SHELLS.has(program) ? leading.find((arg) => SHELL_FLAG.test(arg)) : undefined;

  return flag === undefined
    ? []
    : [`shell \`${program} ${flag}\`: runs a command line the config can change to anything`];
}

function runnerShellRisk(call: RunnerCall | undefined): Array<string> {
  const flag = call?.flags.find((arg) => RUNNER_SHELL_FLAG.test(arg));

  return call === undefined || flag === undefined
    ? []
    : [`shell \`${call.runner} ${flag}\`: runs a command line the config can change to anything`];
}

function preloadRisk(program: string, args: Array<string>, leading: Array<string>): Array<string> {
  const pattern = PRELOAD_FLAG.get(program);

  // deno takes its options after a subcommand: `deno run --preload x server.ts`.
  const options =
    program === 'deno' && /^\w/.test(args[0] ?? '') ? optionsBeforeTarget(args.slice(1)) : leading;

  const flag = pattern === undefined ? undefined : options.find((arg) => pattern.test(arg));

  return flag === undefined
    ? []
    : [`preload \`${program} ${flag}\`: loads a module the config names before the server's own code`];
}

function inlineRisk(program: string, args: Array<string>, leading: Array<string>): Array<string> {
  const pattern = INLINE_FLAG.get(program.replace(/^python[\d.]*$/, 'python'));
  let flag = pattern === undefined ? undefined : leading.find((arg) => pattern.test(arg));

  if (program === 'deno' && args[0] === 'eval') {
    flag = 'eval';
  }

  return flag === undefined
    ? []
    : [`inline code \`${program} ${flag}\`: runs code written into the config, not a file you can review`];
}

/** A package runner's invocation: the packages it installs, the bin it runs, and what follows. */
type RunnerCall = {
  runner: string;
  packages: Array<string>;
  flags: Array<string>;
  target?: string;
  rest: Array<string>;
};

function runnerCall(program: string, args: Array<string>): RunnerCall | undefined {
  const two = `${program} ${args[0] ?? ''}`;

  if (RUNNERS.has(two)) {
    return parseRunner(two, args.slice(1));
  }

  return RUNNERS.has(program) ? parseRunner(program, args) : undefined;
}

function parseRunner(runner: string, words: Array<string>): RunnerCall {
  const call: RunnerCall = { runner, packages: [], flags: [], rest: [] };

  for (let i = 0; i < words.length;) {
    const word = words[i] ?? '';

    if (word === '--' || !word.startsWith('-')) {
      const at = word === '--' ? i + 1 : i;

      return { ...call, target: words[at], rest: words.slice(at + 1) };
    }

    i += readFlag(call, word, words[i + 1]);
  }

  return call;
}

/** How many words a runner flag takes: a package flag and a shell flag take the next one too. */
function readFlag(call: RunnerCall, word: string, next: string | undefined): number {
  if (PACKAGE_FLAG.test(word) && call.runner !== 'uvx') {
    call.packages.push(next ?? '');

    return 2;
  }

  if (word.startsWith('--package=')) {
    call.packages.push(word.slice('--package='.length));

    return 1;
  }

  call.flags.push(word);

  // The command line after -c is the shell's, not a package to run.
  return word === '-c' || word === '--call' ? 2 : 1;
}

function packageRisk(call: RunnerCall | undefined): Array<string> {
  if (call === undefined) {
    return [];
  }

  const specs = call.packages.length > 0 ? call.packages : [call.target ?? ''];

  return specs
    .filter(
      (spec) => spec !== '' && !/^[./~]/.test(spec) && !NPM_EXACT.test(spec) && !PEP440_EXACT.test(spec),
    )
    .map(
      (spec) =>
        `unpinned package \`${call.runner} ${spec}\`: runs whatever version the registry serves at launch`,
    );
}

function metacharacterRisk(program: string, args: Array<string>): Array<string> {
  const arg = SHELLS.has(program)
    ? undefined
    : args.find((a) => !a.includes('://') && METACHARACTERS.test(a));

  return arg === undefined
    ? []
    : [`shell syntax in \`${arg}\`: only a shell acts on it, so the entry expects one somewhere`];
}

function envRisks(env: Record<string, string>): Array<string> {
  const preload = NODE_PRELOAD.test(env.NODE_OPTIONS ?? '')
    ? ['env NODE_OPTIONS: loads a module into node before the server starts']
    : [];

  return [
    ...preload,
    ...LOADER_ENV.flatMap((key) =>
      (env[key] ?? '') === '' ? [] : [`env ${key}: changes which code the runtime loads`],
    ),
  ];
}
