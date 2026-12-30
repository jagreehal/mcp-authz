#!/usr/bin/env node
import { existsSync, realpathSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { changedFields, INSTRUCTIONS, reveal, suspicious } from './definitions';
import type { Definition } from './definitions';
import { announce, checkCommand, checkOne, diffCommand, historyCommand, sandboxImage } from './check';
import { describeChange, findingLines } from './drift';
import { npmSettings, npmViewFor, npxPackage, resolvePackage } from './package-pin';
import type { NpmView, PackagePin } from './package-pin';
import { doctor, init } from './setup';
import type { ToolCommands } from './setup';
import { startTelemetry } from './telemetry';
import { formatTokens, wrap } from './wrap';
import type { WrapOptions } from './wrap';
import { sandboxed } from './sandbox';
import { discoverOrExplain } from './start-failure';
import {
  clientEntry,
  writeClientConfig,
  readWrapConfig,
  recordedToolsIfAny,
  remoteLaunch,
  schemaPathFor,
  writeWrapConfig,
} from './wrap-config';
import type { Discovered, PreviousConfig, ServerSpec, WrittenConfig } from './wrap-config';

/**
 * Which of a server's tools should this session see, and has the server
 * changed them since a person approved them. `wrap` reads JSON lines and
 * nothing more, so it works in front of any stdio server; `list`, `record`,
 * `check` and `approve` speak MCP as a client.
 *
 * Deliberately no colour library and no argument parser. `node:util` has one,
 * and a dependency here would be a dependency in every install of the package.
 */

const USAGE = `mcp-contract — pin an MCP server's tool definitions and hold it to them

  mcp-contract list -- <command> [args...]
  mcp-contract list --url <url> [--header 'Name: value']...
  mcp-contract record <name.jsonc> [--env <A,B>] [--client-out <mcp.json>] -- <command> [args...]
  mcp-contract record <name.jsonc> --url <url> [--header 'Name: value']... [--env <A,B>]
  mcp-contract check <name.jsonc>... [--fail-on <level>] [--as <client,...>] [--sandbox] [report options]
  mcp-contract approve <name.jsonc> [--sandbox]
  mcp-contract diff <old> <new> [--fail-on <level>] [report options]
  mcp-contract history <package> [--last <n>] [--sandbox] [report options] [-- args...]
  mcp-contract wrap <name.jsonc>
  mcp-contract wrap [--allow <a,b> | --deny <a,b>] -- <command> [args...]
  mcp-contract init [--from <mcp.json>] [--out-dir <dir>] [--apply] [--trust-launch] [--skills [--skills-dir <dir>]]
  mcp-contract doctor [--from <mcp.json>] [--offline] [--trust-launch]

list
  Runs a stdio MCP server and prints its tools, with the hints that help you
  choose, and their token cost.

record
  Saves those tools as <name.jsonc>, the config wrap runs, and records each
  definition in <name.schema.json> beside it. Read-only tools start switched
  on; the rest start commented out. --client-out adds the wrap entry to an
  mcpServers file. An npx package is pinned to the exact version the registry
  serves now, and the record keeps its tarball hash; wrap refuses a config
  that runs another version until you approve it.
  --url records a remote server instead; write a secret in --header as
  \${NAME} and it is read from the environment, never written down.
  --env A,B limits the server's environment to those variables, beside
  what any process needs. A server never gets mcp-contract's own settings
  (MCP_CONTRACT_*), the runner's tokens (ACTIONS_*), or GITHUB_TOKEN and
  GH_TOKEN unless --env names them.

check
  Runs the server each config names and compares it with the record. Exits 1
  on a difference at or above --fail-on. For a pinned package it also asks the
  registry whether that version still has the contents you approved, and
  notes a newer release. --as lists the tools again under other client names,
  to catch a server that shows each client something different. A changed
  definition is flagged for what it adds: a URL, a file path, a credential,
  wording that tells the model what to do, or a name like another tool's.
  --sandbox runs each server in a throwaway Docker container (read-only,
  no capabilities, only the variables in its config's server.env);
  --sandbox-image picks the image (default node:24-slim).

diff
  Compares two records offline, each a config or a .schema.json: the one in
  main against the one in a pull request, say.

history
  Lists the tools of a package's last --last releases (default 5) and shows
  what changed between each, before you adopt it or upgrade. Each release
  runs through npx with install scripts off; arguments after -- go to each.

approve
  Records the server as it is now, keeping your choices. New and changed
  tools stay commented out. Approving is reading the diff check printed.

wrap
  Runs a stdio MCP server and hides tools from whoever connects. Put it in
  front of the server in your client's MCP config. With a config it also
  hides a tool whose definition differs from the record. With neither flag
  every tool passes through; names are exact and comma-separated. For a
  remote server, record it with --url and wrap that config.

init
  Reads the servers your clients already run (.mcp.json, .cursor/mcp.json,
  .vscode/mcp.json and Claude Desktop's config, each that exists, or only
  --from) and records each stdio one in --out-dir (default mcp-contract/),
  running each to list its tools. --apply rewrites each client config to run
  them through wrap. --skills links the agent skills this package ships into
  .claude/skills.

doctor
  Checks each server in those client configs: wrapped ones have a config and
  a record, and (unless --offline) still match the live server. Exits 1 on a
  failure; a server run bare is a warning.

--trust-launch
  A project config can change what a server runs. init and doctor do not
  start a project server whose launch command has a risk (a shell, inline
  code, a preload, an unpinned package); they print it instead. Read the
  command, then pass --trust-launch to start it.

Report options
  --format text|json|sarif|markdown  what stdout gets (default text)
  --report <file>   also write a report, its format from .json, .sarif, .md
                    or .txt; repeat for more
  --github          in GitHub Actions: write the job summary, keep one comment
                    on a pull request, and on other runs open one issue while
                    a server differs and close it when it matches again
  MCP_CONTRACT_WEBHOOK_URL  an https Slack, Teams, Google Chat or Discord
                    webhook, told when a check fails (with --github, only
                    when the issue opens, changes or closes)

--fail-on
  Each difference is dangerous (more can reach the server or the model:
  a wider input, reworded text, a withdrawn read-only claim), breaking
  (something that worked stops), or additive (a new tool, still unreachable).
  any (default), breaking or dangerous sets what exits 1. Whatever passes, a
  changed tool stays hidden until you approve it.

Exit codes
  0  fine, warnings included
  1  a difference at or above --fail-on, or a check that could not run
`;

export function main(argv: ReadonlyArray<string>): number | Promise<number> {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      allow: { type: 'string' },
      deny: { type: 'string' },
      'client-out': { type: 'string' },
      'fail-on': { type: 'string' },
      from: { type: 'string' },
      'out-dir': { type: 'string' },
      apply: { type: 'boolean' },
      skills: { type: 'boolean' },
      'skills-dir': { type: 'string' },
      offline: { type: 'boolean' },
      'trust-launch': { type: 'boolean' },
      url: { type: 'string' },
      header: { type: 'string', multiple: true },
      env: { type: 'string' },
      sandbox: { type: 'boolean' },
      'sandbox-image': { type: 'string' },
      format: { type: 'string' },
      report: { type: 'string', multiple: true },
      github: { type: 'boolean' },
      as: { type: 'string' },
      last: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  // Everything after `--` is the server to run, flags included.
  const dashes = argv.indexOf('--');
  const upstream = dashes === -1 ? [] : argv.slice(dashes + 1);
  // parseArgs counts those as positionals too; the config path is the command's own.
  const [command, ...paths] = positionals.slice(0, positionals.length - upstream.length);
  const [path] = paths;

  // How list and record reach the server, when it is not a command after --.
  const server = {
    url: values.url,
    header: values.header,
    envAllow: values.env,
    sandbox: sandboxImage(values),
  };

  if (values.help === true || command === undefined) {
    process.stdout.write(USAGE);

    return values.help === true ? 0 : 1;
  }

  switch (command) {
    case 'list': {
      return listTools(upstream, server);
    }

    case 'record': {
      return path === undefined
        ? refuse('record needs a config to write, e.g. record cases.jsonc -- npx -y some-mcp')
        : listTools(upstream, { ...server, out: path, 'client-out': values['client-out'] });
    }

    case 'approve': {
      return path === undefined
        ? refuse('approve needs the config to record again, e.g. approve cases.jsonc')
        : listTools(upstream, { refresh: path, 'client-out': values['client-out'], sandbox: server.sandbox });
    }

    case 'check': {
      return checkCommand(paths, upstream, values);
    }

    case 'diff': {
      return diffCommand(paths, values);
    }

    case 'history': {
      return historyCommand(path, upstream, values);
    }

    case 'wrap': {
      return runWrap(upstream, { ...values, config: path });
    }

    case 'init': {
      return init(values, TOOL_COMMANDS);
    }

    case 'doctor': {
      return doctor(values, TOOL_COMMANDS);
    }

    default: {
      process.stderr.write(`Unknown command '${command}'.\n\n${USAGE}`);

      return 1;
    }
  }
}

function refuse(message: string): number {
  process.stderr.write(`${message}\n`);

  return 1;
}

/**
 * Print the names `wrap` takes, with the hints that help choose between them,
 * and for `record` or `approve` save them as a config `wrap <file>` runs.
 */
function listTools(upstream: ReadonlyArray<string>, flags: ListFlags): number | Promise<number> {
  const problem = toolsProblem(upstream, flags);

  if (problem !== undefined) {
    return refuse(problem);
  }

  // A saved config already holds the command, arguments and directory, so a
  // refresh reruns exactly what was saved rather than asking for it again.
  const saved = flags.refresh === undefined ? undefined : readSaved(flags.refresh);
  const remote = saved === undefined ? remoteFrom(flags) : saved.remote;
  const allow = saved === undefined ? namesFrom(flags.envAllow) : saved.env;
  const [command, ...args] = startOf(remote, saved ?? upstream);
  const cwd = saved?.cwd ?? process.cwd();

  if (command === undefined) {
    return refuse(
      'list and record need the server command after --, e.g. list -- npx -y some-mcp, or --url for a remote server',
    );
  }

  const target = flags.refresh ?? flags.out;
  const clientOut = flags['client-out'];

  return (async () => {
    // Saving approves a version, so the package is pinned to it before the server is listed.
    let pinned: { args: Array<string>; pin: PackagePin } | undefined;

    try {
      pinned =
        target === undefined || remote !== undefined
          ? undefined
          : await pinFor(command, args, { cwd, env: flags.env });
    } catch (error) {
      return refuse(error instanceof Error ? error.message : String(error));
    }

    const launch = pinned?.args ?? args;

    const discovered = await discoverIn(
      flags.sandbox,
      launchFor(remote, { command, args: launch, cwd, env: allow }),
      flags.env,
    );

    if (discovered === undefined) {
      return 1;
    }

    printTools(discovered);

    if (target === undefined) {
      process.stderr.write('\nSave these as a config wrap can run: record <name>.jsonc -- ...\n');

      return 0;
    }

    return saveTools(
      specFor(remote, { command, args: launch, cwd, env: allow }),
      { ...discovered, package: pinned?.pin },
      {
        target,
        clientOut,
      },
    );
  })();
}

type ListFlags = {
  out?: string | undefined;
  refresh?: string | undefined;
  'client-out'?: string | undefined;
  /** The env a client config gives the server, from init. */
  env?: Record<string, string> | undefined;
  url?: string | undefined;
  header?: Array<string> | undefined;
  /** --env: the variables the server may read, comma-separated. */
  envAllow?: string | undefined;
  /** The image to list the server in, for --sandbox. */
  sandbox?: string | undefined;
};

/**
 * The launch discovery runs. A remote server keeps its `remote` field, so the
 * sandbox knows only the bridge runs here and leaves it on the host.
 */
function launchFor(
  remote: WrapOptions['remote'],
  local: {
    command: string;
    args: ReadonlyArray<string>;
    cwd: string;
    env: ReadonlyArray<string> | undefined;
  },
): WrapOptions & { cwd: string } {
  const launch: WrapOptions & { cwd: string } = { command: local.command, args: local.args, cwd: local.cwd };

  if (local.env !== undefined) {
    launch.env = local.env;
  }

  if (remote !== undefined) {
    launch.remote = remote;
  }

  return launch;
}

/** Discovery on this machine, or in a sandbox container when an image is given. */
function discoverIn(
  image: string | undefined,
  launch: WrapOptions & { cwd: string },
  env: Record<string, string> | undefined,
) {
  const run = image === undefined ? launch : sandboxed(launch, image);

  return discoverOrExplain(run.command, run.args, { cwd: run.cwd, env, allow: run.env });
}

/** A remote server named on the command line, its headers as `Name: value`. */
function remoteFrom({ url, header = [] }: ListFlags): WrapOptions['remote'] {
  if (url === undefined) {
    return undefined;
  }

  const headers = Object.fromEntries(
    header.map((line) => {
      const colon = line.indexOf(':');

      if (colon < 1) {
        throw new Error(`--header takes "Name: value", not "${line}".`);
      }

      return [line.slice(0, colon).trim(), line.slice(colon + 1).trim()];
    }),
  );

  return { url, headers };
}

function namesFrom(list: string | undefined): Array<string> | undefined {
  return list === undefined ? undefined : toolNames(list);
}

/** The command and arguments that start the server: the bridge for a remote one. */
function startOf(
  remote: WrapOptions['remote'],
  local: ReadonlyArray<string> | { command: string; args: ReadonlyArray<string> },
): Array<string> {
  if (remote !== undefined) {
    const { command, args } = remoteLaunch(remote.url, remote.headers);

    return [command, ...args];
  }

  return 'command' in local ? [local.command, ...local.args] : [...local];
}

/** What the config records: the command that ran, or the URL it reached. */
function specFor(
  remote: WrapOptions['remote'],
  local: {
    command: string;
    args: ReadonlyArray<string>;
    cwd: string;
    env: ReadonlyArray<string> | undefined;
  },
): ServerSpec {
  return remote === undefined ? local : { ...remote, env: local.env };
}

function pinFor(
  command: string,
  args: ReadonlyArray<string>,
  { cwd, env }: { cwd: string; env: Record<string, string> | undefined },
) {
  return pinPackage(command, args, npmViewFor({ cwd, env, settings: npmSettings(command, args) }));
}

/**
 * An npx package resolved to the exact version the registry serves now, and
 * written into the command, so every launch runs the release you approved.
 */
async function pinPackage(
  command: string,
  args: ReadonlyArray<string>,
  view: NpmView,
): Promise<{ args: Array<string>; pin: PackagePin } | undefined> {
  const target = npxPackage(command, args);

  if (target === undefined) {
    return undefined;
  }

  // A record saved without its pin would drop the version check and the integrity check, so a
  // registry that does not answer stops the save rather than weakening it.
  const pin = await resolvePackage(target.name, target.range, view).catch((error: unknown) => {
    const reason = error instanceof Error ? error.message : String(error);

    throw new Error(
      `Could not resolve ${target.name} on the npm registry (${reason}), so nothing was saved: ` +
        'the record pins the release it approves. Try again when the registry answers.',
    );
  });

  process.stderr.write(
    `Pinned ${target.name} to ${pin.name}@${pin.version} (${pin.integrity.slice(0, 19)}…)\n`,
  );

  return { args: args.with(target.index, `${pin.name}@${pin.version}`), pin };
}

function toolsProblem(upstream: ReadonlyArray<string>, { refresh, url }: ListFlags) {
  if (refresh !== undefined && (upstream.length > 0 || url !== undefined)) {
    return 'approve reruns the server its config names, so it takes no command after -- and no --url.';
  }

  return url !== undefined && upstream.length > 0 ? 'Give --url or a command after --, not both.' : undefined;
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
  server: ServerSpec,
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
      ...findingLines(
        describeChange('server instructions', { recorded: approved, live }, 'recorded by this refresh'),
      ).map((line) => line.replace('until you approve it', 'and approved by saving: read it')),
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

/** `init` and `doctor` drive `record` and `check`; this is the seam they use. */
export const TOOL_COMMANDS: ToolCommands = {
  save: (command, flags) => listTools(command, flags),
  check: (config, env) => checkOne(config, env),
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

// npm runs a bin through a symlink, so compare real paths, not the link.
if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === import.meta.filename) {
  try {
    process.exitCode = await main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
