#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import { definePolicy, reconcile } from './policy';
import type { Identity, MatchedRule, PolicySpec } from './policy';
import { VERIFIED_CLAIMS } from './identity';
import { changedFields, INSTRUCTIONS, missingDefinitions, reveal, suspicious } from './definitions';
import type { Definition } from './definitions';
import { formatTokens, startTelemetry, wrap } from './wrap';
import type { WrapOptions } from './wrap';
import { classify, failOnFrom, finding, report, worst } from './drift';
import type { Finding, Severity } from './drift';
import { doctor, init } from './setup';
import type { ToolCommands } from './setup';
import type * as Testing from './testing';
import {
  clientEntry,
  discover as discoverTools,
  writeClientConfig,
  parseJsonc,
  readWrapConfig,
  recordedTools,
  recordedToolsIfAny,
  schemaPathFor,
  writeWrapConfig,
} from './wrap-config';
import type { Discovered, PreviousConfig, WrittenConfig } from './wrap-config';

/**
 * Two questions a policy file cannot answer by being read.
 *
 * `check` runs the same reconciliation the server runs at boot, without booting
 * it, so CI catches drift on the pull request rather than on deploy. `explain`
 * answers "why can Alice do this", which nothing else answers at all: the
 * decision carries the permissions, and only `policy.explain` carries the rules
 * that produced them.
 *
 * `tools` and `wrap` answer a third: which of a server's tools should this
 * session see. `wrap` reads JSON lines and nothing more, so it works in front of
 * any stdio server; `tools` is the one command that speaks MCP as a client.
 *
 * Deliberately no colour library and no argument parser. `node:util` has one,
 * and a dependency here would be a dependency in every install of the package.
 */

const USAGE = `mcp-authz — inspect a policy without running a server

  mcp-authz check <policy.json> [--capabilities <map.json>]
  mcp-authz record <connector.ts> [--out <permissions.ts>]
  mcp-authz record --upstream <url> [--token <bearer>] [--out <permissions.ts>]
  mcp-authz record <connector.ts|--upstream <url>> --check <permissions.ts> [--fail-on <level>]
  mcp-authz explain <policy.json> --identity <identity.json>|- [--capabilities <map.json>]
  mcp-authz tools -- <command> [args...]
  mcp-authz tools --out <name.jsonc> [--client-out <mcp.json>] -- <command> [args...]
  mcp-authz tools --check <name.jsonc> [--fail-on <level>]
  mcp-authz tools --refresh <name.jsonc>
  mcp-authz wrap <name.jsonc>
  mcp-authz wrap [--allow <a,b> | --deny <a,b>] -- <command> [args...]
  mcp-authz init [--from <mcp.json>] [--out-dir <dir>] [--apply] [--trust-launch] [--skills [--skills-dir <dir>]]
  mcp-authz doctor [--from <mcp.json>] [--offline] [--trust-launch]

Files
  <policy.json>     the object you would hand definePolicy
  --capabilities    a .json map, or a .ts/.js module exporting PERMISSIONS,
                    which is what record writes
  --identity        an Identity, or a decoded token payload (iss, sub, email,
                    email_verified, hd). Use - to read it from stdin.

wrap
  Runs a stdio MCP server and hides tools from whoever connects. Put it in
  front of the server in your client's MCP config. With neither flag every
  tool passes through; names are exact and comma-separated. For a remote
  server, wrap the bridge: -- npx -y mcp-remote <url>

init
  Reads the servers your clients already run (.mcp.json, .cursor/mcp.json,
  .vscode/mcp.json and Claude Desktop's config, each that exists, or only
  --from) and saves a wrap config for each stdio one in --out-dir (default
  mcp-authz/), running each to list its tools. --apply rewrites each client
  config to run them through wrap. --skills links the agent skills this
  package ships into .claude/skills.

doctor
  Checks each server in those client configs: wrapped ones have a config and
  a record, and (unless --offline) still match the live server. Exits 1 on a
  failure; a server run bare is a warning.

--trust-launch
  A project config can change what a server runs. init and doctor do not
  start a project server whose launch command has a risk (a shell, inline
  code, a preload, an unpinned package); they print it instead. Read the
  command, then pass --trust-launch to start it.

--check and --fail-on
  Each difference is dangerous (more can reach the server or the model:
  a wider input, reworded text, a withdrawn read-only claim), breaking
  (something that worked stops), or additive (a new tool, still unreachable).
  --fail-on any (default), breaking or dangerous sets what exits 1. Whatever
  passes, a changed capability stays hidden until you record it again.

Exit codes
  0  fine, warnings included
  1  the policy is invalid, or a capability no role can reach
`;

export function main(argv: ReadonlyArray<string>): number | Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      capabilities: { type: 'string' },
      identity: { type: 'string' },
      out: { type: 'string' },
      upstream: { type: 'string' },
      token: { type: 'string' },
      check: { type: 'string' },
      allow: { type: 'string' },
      deny: { type: 'string' },
      refresh: { type: 'string' },
      'client-out': { type: 'string' },
      'fail-on': { type: 'string' },
      from: { type: 'string' },
      'out-dir': { type: 'string' },
      apply: { type: 'boolean' },
      skills: { type: 'boolean' },
      'skills-dir': { type: 'string' },
      offline: { type: 'boolean' },
      'trust-launch': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  const [command, policyPath] = positionals;
  // For `tools` and `wrap`, everything after `--` is the server to run, flags
  // included. Other commands keep the usual meaning: a path that starts with -.
  const dashes = argv.indexOf('--');
  const upstream = dashes === -1 ? [] : argv.slice(dashes + 1);
  // parseArgs counts those as positionals too; `wrap <file>` wants only its own.
  const [, ownPath] = positionals.slice(0, positionals.length - upstream.length);

  if (values.help === true || command === undefined) {
    process.stdout.write(USAGE);

    return values.help === true ? 0 : 1;
  }

  const failOn = failOnFrom(values['fail-on']);

  switch (command) {
    case 'init': {
      return init(values, TOOL_COMMANDS);
    }

    case 'doctor': {
      return doctor(values, TOOL_COMMANDS);
    }

    case 'tools': {
      return values.check === undefined
        ? listTools(upstream, values)
        : checkWrapConfig(values.check, upstream, { failOn });
    }

    case 'wrap': {
      return runWrap(upstream, { ...values, config: ownPath });
    }

    case 'record': {
      return recordCommand(policyPath, values, failOn);
    }

    default: {
      return policyCommand(command, policyPath, values);
    }
  }
}

/** `record` takes a module rather than a policy, so it branches before any policy file is read. */
function recordCommand(
  modulePath: string | undefined,
  flags: { upstream?: string; token?: string; out?: string; check?: string },
  failOn: Severity,
): Promise<number> | number {
  const options = { out: flags.out, against: flags.check, failOn };

  if (flags.upstream !== undefined) {
    return record({ upstream: flags.upstream, token: flags.token }, options);
  }

  if (modulePath === undefined) {
    return refuse('record needs a module whose default export builds the server, or --upstream <url>.');
  }

  return record({ module: modulePath }, options);
}

/** `check` and `explain`: the commands that read a policy file. */
function policyCommand(
  command: string,
  policyPath: string | undefined,
  flags: { identity?: string; capabilities?: string },
): number | Promise<number> {
  if (policyPath === undefined) {
    return refuse(`${command} needs a path to a policy file.`);
  }

  // `check` reads files and starts nothing. Comparing a wrap config with its
  // server means running the command the file names, which belongs to `tools`.
  if (command === 'check' && isWrapConfig(policyPath)) {
    return refuse(
      `${policyPath} is a wrap config. To compare it with its server, which starts the command it ` +
        `names, run: mcp-authz tools --check ${policyPath}`,
    );
  }

  const policy = definePolicy(readJson(policyPath, POLICY_SPEC, 'Policy must be an object.'));

  const run = (capabilities: ReadonlyMap<string, string> | undefined): number =>
    answer(command, policy, { identity: flags.identity, capabilities });

  if (flags.capabilities === undefined) {
    return run(undefined);
  }

  // `record` writes a module, so reading only JSON here left the documented loop
  // open: you could generate a map and then not check it. A .json path stays
  // synchronous, which is what every other command is.
  if (flags.capabilities.endsWith('.json')) {
    return run(readJson(flags.capabilities, CAPABILITIES, capabilitiesProblem(flags.capabilities)));
  }

  return importCapabilities(flags.capabilities).then(run);
}

type Policy = ReturnType<typeof definePolicy>;

function answer(
  command: string,
  policy: Policy,
  {
    identity,
    capabilities,
  }: { identity: string | undefined; capabilities: ReadonlyMap<string, string> | undefined },
): number {
  if (command === 'check') {
    return check(policy, capabilities);
  }

  if (command === 'explain') {
    if (identity === undefined) {
      return refuse('explain needs --identity <file>, or - for stdin.');
    }

    return explain(policy, readIdentity(identity), capabilities);
  }

  process.stderr.write(`Unknown command '${command}'.\n\n${USAGE}`);

  return 1;
}

function refuse(message: string): number {
  process.stderr.write(`${message}\n`);

  return 1;
}

/**
 * Print the names `wrap` takes, with the hints that help choose between them,
 * and with --out or --refresh save them as a config `wrap <file>` runs.
 */
function listTools(
  upstream: ReadonlyArray<string>,
  flags: { out?: string; refresh?: string; 'client-out'?: string; env?: Record<string, string> },
): number | Promise<number> {
  const problem = toolsProblem(upstream, flags);

  if (problem !== undefined) {
    return refuse(problem);
  }

  // A saved config already holds the command, arguments and directory, so a
  // refresh reruns exactly what was saved rather than asking for it again.
  const saved = flags.refresh === undefined ? undefined : readSaved(flags.refresh);
  const [command, ...args] = saved === undefined ? upstream : [saved.command, ...saved.args];
  const cwd = saved?.cwd ?? process.cwd();

  if (command === undefined) {
    return refuse('tools needs the server command after --, e.g. tools -- npx -y some-mcp');
  }

  const target = flags.refresh ?? flags.out;
  const clientOut = flags['client-out'];

  return discover(command, args, { cwd, env: flags.env }).then((discovered) => {
    if (discovered === undefined) {
      return 1;
    }

    printTools(discovered);

    if (target === undefined) {
      process.stderr.write('\nSave these as a config wrap can run: tools --out <name>.jsonc -- ...\n');

      return 0;
    }

    return saveTools({ command, args, cwd }, discovered, { target, clientOut });
  });
}

function toolsProblem(upstream: ReadonlyArray<string>, { refresh, out }: { refresh?: string; out?: string }) {
  if (refresh === undefined) {
    return undefined;
  }

  if (upstream.length > 0) {
    return 'tools --refresh reruns the server its config names, so it takes no command after --.';
  }

  return out === undefined ? undefined : 'tools takes --out or --refresh, not both.';
}

/** A saved config, without its record: a refresh is how a missing or damaged one is replaced. */
function readSaved(path: string) {
  const saved = readWrapConfig(path, { record: false });

  announce(saved, path);

  return saved;
}

function printTools({ tools, instructions }: Discovered): void {
  const width = Math.max(...tools.map((tool) => tool.name.length));
  const rows = tools.map((tool) => ({ tool, cost: `${formatTokens(tool.tokens)} tokens` }));
  const costWidth = Math.max(...rows.map((row) => row.cost.length));

  for (const { tool, cost } of rows) {
    process.stdout.write(
      `${tool.name.padEnd(width)}  ${tool.hint.padEnd(11)}  ${cost.padStart(costWidth)}  ${tool.description}`.trimEnd() +
        '\n',
    );
  }

  // On stderr, so a script reading the list gets only the list.
  for (const tool of tools.filter((t) => t.warnings.length > 0)) {
    process.stderr.write(
      `⚠ ${tool.name} ${tool.warnings.join(' and ')}: read its definition before you allow it.\n`,
    );
  }

  if (instructions !== undefined) {
    process.stderr.write(
      `\nThe server's instructions to the model, which wrap holds to this record:\n  ${reveal(instructions)}\n`,
    );

    for (const warning of suspicious({ instructions })) {
      process.stderr.write(`⚠ the instructions ${warning}: read them before you use this server.\n`);
    }
  }
}

function saveTools(
  server: { command: string; args: ReadonlyArray<string>; cwd: string },
  discovered: Discovered,
  { target, clientOut }: { target: string; clientOut: string | undefined },
): number {
  const recorded = existsSync(target) ? recordedToolsIfAny(target) : undefined;

  showInstructionsChange(recorded, discovered.instructions);

  const previous = existsSync(target)
    ? { options: readWrapConfig(target, { record: false }), recorded }
    : undefined;

  const written = writeWrapConfig(target, server, { ...discovered, previous });

  const lines = [
    '',
    `Saved ${target} (${summary(written, previous)}) and ${schemaPathFor(target)}.`,
    `The model sees ${formatTokens(written.tokens.allowed)} of ${formatTokens(written.tokens.total)} tokens of tool definitions.`,
  ];

  if (clientOut !== undefined) {
    writeClientConfig(clientOut, target);
    lines.push(`Added it to ${clientOut}; give it the env the server needs there.`);
  }

  lines.push(
    "Add this to your client's mcpServers, with the env the server needs:",
    '',
    clientEntry(target),
    '',
  );
  process.stdout.write(lines.join('\n'));

  return 0;
}

/**
 * Saving is approving, and instructions have no line to leave commented out,
 * so a change to them is shown here, word for word, before it is kept.
 */
function showInstructionsChange(
  recorded: ReadonlyMap<string, Definition> | undefined,
  instructions: string | undefined,
): void {
  if (recorded === undefined) {
    return;
  }

  const approved = recorded.get(INSTRUCTIONS) ?? {};
  const live = instructions === undefined ? {} : { instructions };

  if (changedFields(approved, live).length === 0) {
    return;
  }

  process.stderr.write(
    [
      '',
      ...describeChange(
        'server instructions',
        { recorded: approved, live },
        'recorded by this refresh',
      ).lines.map((line) => line.replace('until you approve it', 'and approved by saving: read it')),
      '',
    ].join('\n'),
  );
}

function summary(
  { allowed, commented, added, changed }: WrittenConfig,
  previous: PreviousConfig | undefined,
): string {
  if (previous === undefined) {
    return `${allowed} read-only allowed, ${commented} commented out for you to choose`;
  }

  if (previous.recorded === undefined) {
    return `no record to compare against, so all ${commented} commented out for you to approve again`;
  }

  return `${allowed} allowed, ${commented} commented out, ${added} new and ${changed} changed since last saved, left commented out`;
}

/**
 * Discovery with a next step for the two common stops: a command that is not
 * installed, and a server that exits at once, which usually means it wants an
 * API key. The server's own message is already on stderr above this one.
 */
async function discover(
  command: string,
  args: ReadonlyArray<string>,
  where: { cwd?: string; env?: Record<string, string> | undefined } = {},
) {
  try {
    return await discoverTools(command, args, where);
  } catch (error) {
    const missing = error instanceof Error && 'code' in error && error.code === 'ENOENT';

    process.stderr.write(
      missing
        ? `Could not start ${command}: command not found. Install it, or give its full path.\n`
        : 'The server exited before listing its tools. Its own error, if it printed one, is above.\n' +
            'If it needs credentials, export them in this shell first: the env in your client\n' +
            'config is not seen here.\n',
    );

    return undefined;
  }
}

/** Say what is about to run when the command comes from a file. */
function announce(options: { command: string; args: ReadonlyArray<string> }, path: string): void {
  process.stderr.write(`Running ${[options.command, ...options.args].join(' ')} from ${path}\n`);
}

function isWrapConfig(path: string): boolean {
  if (path === '-') {
    return false;
  }

  try {
    const value = parseJsonc(readFileSync(path, 'utf8'));

    return value instanceof Object && 'server' in value;
  } catch {
    return false;
  }
}

/**
 * Ask the server what it offers now, and compare it with the config and with
 * the catalogue recorded beside it. Exits 1 on any difference, the way
 * `record --check` does, so CI notices an upgrade that renamed a tool.
 */
async function checkWrapConfig(
  path: string,
  upstream: ReadonlyArray<string>,
  { failOn, env }: { failOn: Severity; env?: Record<string, string> },
): Promise<number> {
  if (upstream.length > 0) {
    process.stderr.write(
      'tools --check runs the server its config names, so it takes no command after --.\n',
    );

    return 1;
  }

  const options = readWrapConfig(path);

  announce(options, path);

  const found = await discover(options.command, options.args, { cwd: options.cwd, env });

  if (found === undefined) {
    return 1;
  }

  const live = found.tools.map((tool) => tool.name);
  // readWrapConfig has already checked the record; this reads it as a Map.
  const recorded = recordedTools(path);
  const listed = options.allow ?? options.deny ?? [];
  const missing = listed.filter((name) => !live.includes(name));

  const findings: Array<Finding> = [
    ...missing.map((name) =>
      finding(
        'breaking',
        `? ${name}`,
        `in "${options.allow ? 'allow' : 'deny'}", but the server has no such tool`,
      ),
    ),
    // With a deny list, a new tool is shown to the model unread.
    ...live.flatMap((name) => {
      if (recorded.has(name)) {
        return [];
      }

      return options.allow
        ? [finding('additive', `+ ${name}`, 'new since last saved; hidden, since it is not in "allow"')]
        : [finding('dangerous', `+ ${name}`, 'new since last saved; shown, since it is not in "deny"')];
    }),
    ...[...recorded.keys()].flatMap((name) =>
      name === INSTRUCTIONS || live.includes(name)
        ? []
        : [finding('breaking', `- ${name}`, 'recorded, but the server no longer offers it')],
    ),
    ...found.tools.flatMap((tool) => {
      const state = options.allow?.includes(tool.name) === true ? 'hidden by wrap' : 'not in use';

      return changes(tool.name, { recorded: recorded.get(tool.name), live: tool.pin }, state);
    }),
    ...changes(
      'server instructions',
      {
        recorded: recorded.get(INSTRUCTIONS) ?? {},
        live: found.instructions === undefined ? {} : { instructions: found.instructions },
      },
      'removed by wrap',
    ),
  ];

  if (findings.length === 0) {
    process.stdout.write(`${live.length} tools, as recorded in ${schemaPathFor(path)}\n`);

    return 0;
  }

  const { text, failed } = report(`${path} does not match the server`, findings, {
    failOn,
    next: [
      missing.length > 0
        ? `Fix or remove the "?" names in ${path}, then run tools --refresh ${path} to record the rest.`
        : `Run tools --refresh ${path} to record the change. Your choices are kept; new and changed tools stay off until you switch them on.`,
    ],
  });

  process.stdout.write(text);

  return failed ? 1 : 0;
}

/** `init` and `doctor` drive the tools commands; this is the seam they use. */
export const TOOL_COMMANDS: ToolCommands = {
  save: (command, flags) => listTools(command, flags),
  check: (config, env) => checkWrapConfig(config, [], { failOn: 'additive', env }),
};

function runWrap(
  upstream: ReadonlyArray<string>,
  { allow, deny, config }: { allow?: string; deny?: string; config?: string },
): number | Promise<number> {
  const problem = wrapProblem(upstream, { allow, deny, config });

  if (problem !== undefined) {
    return refuse(problem);
  }

  // Reading the file can throw, with a message that names it and the field.
  const options = config === undefined ? commandOptions(upstream, { allow, deny }) : readWrapConfig(config);

  if (options === undefined) {
    return refuse(
      'wrap needs a config, e.g. wrap cases.jsonc, or the server command after --, e.g. wrap --deny x -- npx -y some-mcp',
    );
  }

  // When the client stops this process, wrap stops the server with it.
  const stopped = new AbortController();

  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) {
    process.once(signal, () => stopped.abort());
  }

  return startTelemetry(process.env, logLine).then(async (flush) => {
    const code = await wrap(options, {
      input: process.stdin,
      output: process.stdout,
      log: logLine,
      signal: stopped.signal,
    });

    // The client can still hold stdin open after the server exits. Releasing it
    // lets this process exit, which tells the client the server has stopped.
    process.stdin.destroy();
    await flush();

    return code;
  });
}

function logLine(line: string): void {
  process.stderr.write(`${line}\n`);
}

function wrapProblem(
  upstream: ReadonlyArray<string>,
  { allow, deny, config }: { allow?: string; deny?: string; config?: string },
): string | undefined {
  if (allow !== undefined && deny !== undefined) {
    return 'wrap takes --allow or --deny, not both.';
  }

  if (config === undefined) {
    return undefined;
  }

  if (upstream.length > 0) {
    return 'wrap takes a config or a command after --, not both.';
  }

  return allow === undefined && deny === undefined
    ? undefined
    : 'wrap takes a config or --allow/--deny, not both: the list lives in the file.';
}

/** Options from the command line, or none when there is no command to run. */
function commandOptions(
  upstream: ReadonlyArray<string>,
  { allow, deny }: { allow?: string | undefined; deny?: string | undefined },
): WrapOptions | undefined {
  const [command, ...args] = upstream;

  if (command === undefined || command === '') {
    return undefined;
  }

  return { command, args, allow: toolNames(allow), deny: toolNames(deny) };
}

function toolNames(list: string | undefined): Array<string> | undefined {
  return list
    ?.split(',')
    .map((name) => name.trim())
    .filter(Boolean);
}

/** Read the map out of a module `record` produced, or one written by hand. */
async function importCapabilities(path: string): Promise<ReadonlyMap<string, string>> {
  const loaded = CAPABILITIES_MODULE.parse(await import(pathToFileURL(resolve(path)).href));
  const map = CAPABILITIES.safeParse(loaded.PERMISSIONS ?? loaded.default);

  if (!map.success) {
    throw new Error(`${path} must export PERMISSIONS, or default, mapping each capability to a permission.`);
  }

  return map.data;
}

function capabilitiesProblem(path: string): string {
  return `${path} must map each capability to a permission.`;
}

/**
 * An object, checked with z.record but kept as it is: z.record's copy drops a
 * key named __proto__, and a capability or tool by that name would vanish.
 */
const PLAIN_OBJECT = z.record(z.string(), z.unknown());

const OBJECT = z.custom<Definition>((value) => PLAIN_OBJECT.safeParse(value).success);

const CAPABILITIES = OBJECT.transform((object) => new Map(Object.entries(object))).pipe(
  z.map(z.string(), z.string()),
);

const CAPABILITIES_MODULE = z.object({
  PERMISSIONS: z.unknown().optional(),
  default: z.unknown().optional(),
});

// definePolicy checks every field itself, with messages that name the field, so this only names the type.
const POLICY_SPEC = z.custom<PolicySpec>();

/**
 * Read the capabilities off a connector and write the map to start from.
 *
 * `mcp-authz/testing` is imported lazily, so the other commands do not load an
 * MCP client to read a JSON file.
 */
type RecordSource = { module: string } | { upstream: string; token?: string };

type ServerFactory = Parameters<typeof Testing.recordCapabilities>[0];

// The factory is only checked to be callable: recordCapabilities finds out what it builds.
const CONNECTOR_MODULE = z.object({
  default: z.custom<ServerFactory>((value) => z.function().safeParse(value).success),
});

async function record(
  source: RecordSource,
  { out, against, failOn }: { out: string | undefined; against: string | undefined; failOn: Severity },
): Promise<number> {
  const toolkit = await import('./testing');

  let capabilities;

  if ('upstream' in source) {
    // Only a URL and a credential: the case the library has always told people
    // to solve with a gateway. Reading it is not enforcing it.
    capabilities = await toolkit.recordUpstream(source.upstream, { bearer: source.token });
  } else {
    const loaded = CONNECTOR_MODULE.safeParse(await import(pathToFileURL(resolve(source.module)).href));

    if (!loaded.success) {
      return refuse(`${source.module} must default-export a function that builds the server.`);
    }

    capabilities = await toolkit.recordCapabilities(loaded.data.default);
  }

  if (against !== undefined) {
    return drift(capabilities, against, failOn);
  }

  const generated = toolkit.toPermissionsModule(capabilities);

  if (out !== undefined) {
    writeFileSync(out, generated);
  } else {
    process.stdout.write(generated);
  }

  return 0;
}

/**
 * Compare what the server has now against the map somebody committed.
 *
 * The snapshot story needs a test runner, and the upstream path has none — this
 * is what lets a URL-only server be watched from CI at all.
 */
async function drift(
  live: { names: Array<string>; definitions: Record<string, Definition> },
  path: string,
  failOn: Severity,
): Promise<number> {
  const loaded = RECORDED_MODULE.safeParse(await import(pathToFileURL(resolve(path)).href));

  if (!loaded.success) {
    throw new Error(`${path} must export PERMISSIONS and DEFINITIONS the way record writes them.`);
  }

  const priced = [...(loaded.data.PERMISSIONS?.keys() ?? [])];
  const recorded = loaded.data.DEFINITIONS ?? new Map<string, Definition>();

  const findings: Array<Finding> = [
    ...live.names.flatMap((name) =>
      priced.includes(name)
        ? []
        : [finding('additive', `+ ${name}`, 'never priced, so nobody decided who may reach it')],
    ),
    ...priced.flatMap((name) =>
      live.names.includes(name)
        ? []
        : [finding('breaking', `- ${name}`, 'priced here, but the server no longer offers it')],
    ),
    // The proxy refuses to boot without a definition for every priced
    // capability, so a record with a gap is a failure here too, not a pass that
    // checked less than it says.
    ...missingDefinitions(
      priced.filter((name) => live.names.includes(name)),
      recorded,
    ).map((name) =>
      finding(
        'dangerous',
        `? ${name}`,
        'priced, but DEFINITIONS has no record of it, so a change would go unseen',
      ),
    ),
    ...live.names.flatMap((name) =>
      priced.includes(name)
        ? changes(
            name,
            { recorded: recorded.get(name), live: live.definitions[name] ?? {} },
            'hidden by createMcpProxy',
          )
        : [],
    ),
    ...changes(
      'server instructions',
      { recorded: recorded.get(INSTRUCTIONS) ?? {}, live: live.definitions[INSTRUCTIONS] ?? {} },
      'removed by createMcpProxy',
    ),
  ];

  if (findings.length === 0) {
    process.stdout.write(`${live.names.length} capabilities, unchanged since ${path}\n`);

    return 0;
  }

  const { text, failed } = report('The server no longer matches the recorded capabilities', findings, {
    failOn,
    next: ['Re-record when the change is expected, and review the diff.'],
  });

  process.stdout.write(text);

  return failed ? 1 : 0;
}

const RECORDED_MODULE = z.object({
  PERMISSIONS: CAPABILITIES.optional(),
  DEFINITIONS: OBJECT.transform((object) => new Map(Object.entries(object)))
    .pipe(z.map(z.string(), OBJECT))
    .optional(),
});

/** A finding for a recorded definition that changed, or none when it did not or was never recorded. */
function changes(
  name: string,
  { recorded, live }: { recorded: Definition | undefined; live: Definition },
  state: string,
): Array<Finding> {
  if (recorded === undefined || changedFields(recorded, live).length === 0) {
    return [];
  }

  return [describeChange(name, { recorded, live }, state)];
}

/**
 * A changed definition, with the words themselves: a changed description is
 * how a server steers the model, and "definition changed" alone gives you
 * nothing to judge.
 */
function describeChange(
  name: string,
  { recorded, live }: { recorded: Definition; live: Definition },
  state: string,
): Finding {
  const fields = changedFields(recorded, live);
  const reasons = classify(recorded, live);
  const severity = worst(reasons);

  return {
    severity,
    lines: [
      `  ~ ${name}  [${severity}]`,
      `      ${fields.join(', ')} changed since recorded; ${state} until you approve it`,
      ...reasons.map((reason) => `      ${reason.severity}: ${reason.message}`),
      ...fields.flatMap((field) => [
        `      ${field} was: ${shown(recorded, field)}`,
        `      ${field} now: ${shown(live, field)}`,
      ]),
      ...suspicious(live).map((warning) => `      ⚠ now ${warning}`),
    ],
  };
}

function shown(definition: Definition, field: string): string {
  const value = definition[field];

  return value === undefined ? '(absent)' : reveal(JSON.stringify(value));
}

function check(policy: Policy, capabilities: ReadonlyMap<string, string> | undefined): number {
  const lines = [
    `${policy.roles.size} role${policy.roles.size === 1 ? '' : 's'}`,
    `${policy.permissions.length} permission${policy.permissions.length === 1 ? '' : 's'}`,
  ];

  if (capabilities) {
    lines.push(`${capabilities.size} capabilities`);
  }

  for (const line of lines) {
    process.stdout.write(`  ok  ${line}\n`);
  }

  if (!capabilities) {
    process.stdout.write('\nPass --capabilities to reconcile the policy against the tools that use it.\n');

    return 0;
  }

  // The same call the server makes at boot, so the two cannot disagree.
  const { error, warning } = reconcile(policy.roles, capabilities);

  if (warning !== undefined) {
    process.stdout.write(`\n${warning}\n`);
  }

  if (error !== undefined) {
    process.stderr.write(`\n${error}\n`);

    return 1;
  }

  return 0;
}

function explain(
  policy: Policy,
  identity: Identity,
  capabilities: ReadonlyMap<string, string> | undefined,
): number {
  const { principal, matched, deniedBy } = policy.explain(identity);
  process.stdout.write(`${identity.email ?? identity.sub}\n\n`);

  process.stdout.write('Matched rules\n');

  if (matched.length === 0) {
    process.stdout.write('  none, so this caller holds nothing\n');
  }

  for (const rule of matched) {
    const verdict = rule.deny ? 'DENY' : rule.roles.join(', ');
    process.stdout.write(`  rule ${rule.index}  ${describe(rule)} -> ${verdict}\n`);
  }

  if (deniedBy) {
    process.stdout.write(`\nRule ${deniedBy.index} denies, which empties the grant whatever else matched.\n`);
  }

  process.stdout.write(`\nEffective roles\n  ${list(principal.roles)}\n`);
  const permissions = principal.permissions.map((p) => (p === '*' ? '* (every permission)' : p));
  process.stdout.write(`\nPermissions\n  ${list(permissions)}\n`);

  if (capabilities) {
    const usable = [...capabilities].flatMap(([capability, permission]) =>
      principal.can(permission) ? [capability] : [],
    );

    process.stdout.write(`\nCapabilities\n  ${list(usable)}\n`);
  }

  return 0;
}

/** Every field of a match, so a rule that matched on two things reads as two. */
function describe(rule: MatchedRule): string {
  const { claim = {}, ...fields } = rule.match;

  // Keyed by field, so the parts come out in the order the rule names them.
  const parts = new Map<string, Array<string>>([
    ...Object.entries(fields).map(([field, value]): [string, Array<string>] => [
      field,
      [`${field}=${value}`],
    ]),
    ['claim', Object.entries(claim).map(([path, want]) => `${path}=${want}`)],
  ]);

  const described = Object.keys(rule.match).flatMap((field) => parts.get(field) ?? []);

  return described.length > 0 ? described.join(' and ') : 'every caller';
}

function list(values: ReadonlyArray<string>): string {
  return values.length > 0 ? values.join('\n  ') : 'none';
}

// Anything else reads as absent, as a missing claim would.
const NOTHING = z.unknown().transform(() => undefined);
const TEXT = z.union([z.string().min(1), NOTHING]).optional();

const TOKEN = z.object({
  issuer: TEXT,
  iss: TEXT,
  sub: TEXT,
  email: TEXT,
  emailVerified: z.unknown().optional(),
  email_verified: z.unknown().optional(),
  domain: TEXT,
  hd: TEXT,
  claims: z.union([OBJECT, NOTHING]).optional(),
});

/**
 * An Identity as written, or a decoded token payload.
 *
 * This mirrors what the verifier produces, for a caller who has not been
 * verified: `explain` answers a what-if, so it trusts the file it was handed.
 */
function readIdentity(path: string): Identity {
  const payload = readJson(path, OBJECT, 'Identity must be an object.');
  const token = TOKEN.parse(payload);
  const issuer = token.issuer ?? token.iss;

  if (issuer === undefined || token.sub === undefined) {
    throw new Error("Identity needs an issuer ('iss') and a subject ('sub').");
  }

  return {
    issuer,
    sub: token.sub,
    email: token.email,
    emailVerified: token.emailVerified === true || token.email_verified === true,
    domain: token.domain ?? token.hd,
    claims: VERIFIED_CLAIMS.parse(token.claims ?? payload),
  };
}

function readJson<T>(path: string, schema: z.ZodType<T>, problem: string): T {
  const parsed = schema.safeParse(JSON.parse(readFileSync(path === '-' ? 0 : path, 'utf8')));

  if (!parsed.success) {
    throw new Error(problem);
  }

  return parsed.data;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    process.exitCode = await main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
