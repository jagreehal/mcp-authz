import { mkdirSync } from 'node:fs';
import { isAbsolute, join, relative } from 'node:path';
import {
  configScope,
  expandEnv,
  findClientConfigs,
  launchRisks,
  planFor,
  readServers,
} from './client-config';
import type { ConfigScope, Plan, ServerEntry } from './client-config';
import { toolsOf } from './compare';
import { lookalikes } from './signals';
import { installSkills } from './skills';
import { readWrapConfig, recordedTools } from './wrap-config';

/**
 * `init` and `doctor`: the client config a project already has, as the place
 * to start from and the thing to check. They drive the `record` and `check` commands
 * rather than repeat them, so those are handed in.
 */
export type ToolCommands = {
  /** `record`: discover a server and save its config, optionally into a client config. */
  save(
    command: ReadonlyArray<string>,
    flags: { out: string; 'client-out'?: string; env: Record<string, string> },
  ): number | Promise<number>;
  /** `check` at `--fail-on any`: 0 when the server matches its record. */
  check(config: string, env: Record<string, string>): Promise<number>;
};

export type InitFlags = {
  from?: string;
  'out-dir'?: string;
  apply?: boolean;
  skills?: boolean;
  'skills-dir'?: string;
  /** Start a project config's server even when its launch command has risks, once you have read it. */
  'trust-launch'?: boolean;
};

const SCOPE: Record<ConfigScope, string> = {
  project: 'project config: in the repository, so a clone or a pull request can change it',
  user: 'your own config',
};

/** Launch risks worth printing: those in a project config, since the user wrote their own. */
function risksIn(scope: ConfigScope, entry: ServerEntry): Array<string> {
  return scope === 'project' ? launchRisks(entry) : [];
}

/**
 * Put wrap in front of the stdio servers a client already runs: one config per
 * server, discovered with the env the client gives it. Remote servers are named
 * with the way to cover them, since wrap cannot sit in front of a URL.
 */
export async function init(flags: InitFlags, tools: ToolCommands): Promise<number> {
  if (flags.skills === true) {
    linkSkills(flags['skills-dir'] ?? join('.claude', 'skills'));
  }

  const sources = findClientConfigs(flags.from);

  if (sources.length === 0) {
    if (flags.skills === true) {
      return 0;
    }

    process.stderr.write(
      'No MCP client config found (.mcp.json, .cursor/mcp.json, .vscode/mcp.json or Claude Desktop). Pass --from <file>.\n',
    );

    return 1;
  }

  const outDir = flags['out-dir'] ?? 'mcp-contract';
  let code = 0;

  mkdirSync(outDir, { recursive: true });

  for (const source of sources) {
    const where = {
      source,
      scope: configScope(source),
      outDir,
      apply: flags.apply === true,
      trust: flags['trust-launch'] === true,
    };

    code = Math.max(code, await initSource(where, tools));
  }

  if (flags.apply !== true) {
    process.stderr.write(`\nRerun with --apply to switch ${sources.join(', ')} over.\n`);
  }

  return code;
}

type InitWhere = { source: string; scope: ConfigScope; outDir: string; apply: boolean; trust: boolean };

/** One client config, under a heading, since init reads every one it finds. */
async function initSource(where: InitWhere, tools: ToolCommands): Promise<number> {
  process.stderr.write(`\n${where.source} (${SCOPE[where.scope]})\n`);

  const servers = readOrSay(where.source);
  let code = servers === undefined ? 1 : 0;

  for (const [name, entry] of servers ?? []) {
    code = Math.max(code, await initOne({ name, entry }, where, tools));
  }

  return code;
}

async function initOne(
  { name, entry }: { name: string; entry: ServerEntry },
  where: InitWhere,
  tools: ToolCommands,
): Promise<number> {
  const plan = planFor(name, entry);
  const out = join(where.outDir, `${name}.jsonc`);
  // Wrapping hides tools; it does not change what the command runs.
  const warnings = risksIn(where.scope, entry).map((risk) => `  warn  ${risk}\n`);

  process.stderr.write(`\n${name}: `);

  switch (plan.kind) {
    case 'wrapped': {
      process.stderr.write(`already runs through wrap (${plan.config}).\n${warnings.join('')}`);

      return 0;
    }

    case 'remote': {
      process.stderr.write(
        `remote (${plan.url}). Put createMcpProxy in front of it, or wrap the bridge: ` +
          `mcp-contract record ${out} -- npx -y mcp-remote ${plan.url}\n`,
      );

      return 0;
    }

    case 'skip': {
      process.stderr.write(`skipped: ${plan.why}.\n`);

      return 0;
    }

    case 'stdio': {
      const command = [plan.command, ...plan.args].join(' ');

      if (warnings.length > 0 && !where.trust) {
        process.stderr.write(
          `not started: ${command}\n${warnings.join('')}  ` +
            'A project config can change this command. Read it, then rerun with --trust-launch to run it.\n',
        );

        return 1;
      }

      process.stderr.write(`running ${command} from ${where.source}\n${warnings.join('')}`);

      const flags: Parameters<ToolCommands['save']>[1] = { out, env: plan.env };

      if (where.apply) {
        flags['client-out'] = where.source;
      }

      return tools.save([plan.command, ...plan.args], flags);
    }
  }
}

function linkSkills(dir: string): void {
  const { dir: target, installed, skipped } = installSkills(dir);
  const linked = installed.length > 0 ? `linked ${installed.join(', ')}` : 'nothing new';
  const there = skipped.length > 0 ? `; already there: ${skipped.join(', ')}` : '';

  process.stdout.write(`Skills in ${target}: ${linked}${there}\n`);
}

function readOrSay(source: string): Map<string, ServerEntry> | undefined {
  try {
    return readServers(source);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);

    return undefined;
  }
}

type Status = 'ok' | 'warn' | 'FAIL';

/** Whether doctor starts a wrapped server to compare it with its record. */
type Mode = 'live' | 'offline' | 'untrusted';

/** The setup checks people otherwise meet one failed command at a time. */
export async function doctor(
  flags: { from?: string; offline?: boolean; 'trust-launch'?: boolean },
  tools: ToolCommands,
): Promise<number> {
  const results: Array<Status> = [];

  const say = (status: Status, line: string): void => {
    results.push(status);
    process.stdout.write(`  ${status.padEnd(4)}  ${line}\n`);
  };

  const major = Number(process.versions.node.split('.')[0]);

  say(
    major >= 24 ? 'ok' : 'FAIL',
    `Node ${process.versions.node}${major >= 24 ? '' : ', but mcp-contract needs 24 or newer'}`,
  );

  const sources = findClientConfigs(flags.from);

  if (sources.length === 0) {
    say('warn', 'no MCP client config found; pass --from <file>');
  }

  for (const source of sources) {
    for (const [status, line] of await doctorSource(source, flags, tools)) {
      say(status, line);
    }
  }

  for (const line of sharedNames(shownTools(sources))) {
    say('warn', line);
  }

  return results.includes('FAIL') ? 1 : 0;
}

/** The tools each wrapped server shows, by its config. A config doctor cannot read is reported above. */
function shownTools(sources: ReadonlyArray<string>): Map<string, Array<string>> {
  const shown = new Map<string, Array<string>>();

  for (const source of sources) {
    let servers: Map<string, ServerEntry>;

    try {
      servers = readServers(source);
    } catch {
      continue;
    }

    for (const [name, entry] of servers) {
      const plan = planFor(name, entry);

      if (plan.kind !== 'wrapped' || shown.has(plan.config)) {
        continue;
      }

      try {
        const { allow, deny } = readWrapConfig(plan.config, { record: false });
        const recorded = toolsOf(recordedTools(plan.config));

        shown.set(plan.config, allow ? [...allow] : recorded.filter((tool) => deny?.includes(tool) !== true));
      } catch {
        // examine has already said what is wrong with it.
      }
    }
  }

  return shown;
}

/**
 * Names two servers both show, or that look alike: a client that routes a
 * call by tool name can send it to the wrong server.
 */
function sharedNames(shown: ReadonlyMap<string, ReadonlyArray<string>>): Array<string> {
  const configs = [...shown.entries()];

  return configs.flatMap(([config, tools], index) =>
    configs
      .slice(index + 1)
      .flatMap(([other, theirs]) =>
        tools.flatMap((tool) => [
          ...(theirs.includes(tool)
            ? [`${tool} is shown by both ${config} and ${other}; a client may call the wrong one`]
            : []),
          ...lookalikes(tool, theirs).map(
            (twin) => `${tool} (${config}) looks like ${twin} (${other}); a client may call the wrong one`,
          ),
        ]),
      ),
  );
}

/** One client config's lines, headed by the file and whose it is. */
async function doctorSource(
  source: string,
  flags: { offline?: boolean; 'trust-launch'?: boolean },
  tools: ToolCommands,
): Promise<Array<[Status, string]>> {
  const servers = readOrSay(source);
  const scope = configScope(source);

  if (servers === undefined) {
    return [['FAIL', `cannot read ${source}`]];
  }

  const lines: Array<[Status, string]> = [['ok', `reading ${source} (${SCOPE[scope]})`]];

  for (const [name, entry] of servers) {
    lines.push(...(await doctorOne({ name, entry }, { scope, ...flags }, tools)));
  }

  return lines;
}

/** One server's lines: what it is, then each launch risk found in it. */
async function doctorOne(
  { name, entry }: { name: string; entry: ServerEntry },
  flags: { scope: ConfigScope; offline?: boolean; 'trust-launch'?: boolean },
  tools: ToolCommands,
): Promise<Array<[Status, string]>> {
  const plan = planFor(name, entry);

  const risks = [
    ...risksIn(flags.scope, entry).map((risk) => `${name} (project config): ${risk}`),
    ...wrapConfigRisks(name, plan),
  ];

  // A project can change what a risky command runs, so doctor does not start it unless told to.
  const untrusted = risks.length > 0 && flags['trust-launch'] !== true;
  let mode: Mode = untrusted ? 'untrusted' : 'live';

  if (flags.offline === true) {
    mode = 'offline';
  }

  const [status, line] = await examine({ plan, env: entry.env ?? {} }, mode, tools);

  return [[status, `${name}: ${line}`], ...risks.map((risk): [Status, string] => ['warn', risk])];
}

/**
 * A wrap config inside the project arrives with a pull request like the client
 * config does, so the server it starts is checked the same way.
 */
function wrapConfigRisks(name: string, plan: Plan): Array<string> {
  const where = plan.kind === 'wrapped' ? relative(process.cwd(), plan.config) : '..';

  if (plan.kind !== 'wrapped' || where.startsWith('..') || isAbsolute(where)) {
    return [];
  }

  try {
    const { command, args } = readWrapConfig(plan.config, { record: false });

    return launchRisks({ command, args: [...args] }).map((risk) => `${name} (${where}): ${risk}`);
  } catch {
    // examine reports a config it cannot read.
    return [];
  }
}

async function examine(
  { plan, env }: { plan: Plan; env: Record<string, string> },
  mode: Mode,
  tools: ToolCommands,
): Promise<[Status, string]> {
  switch (plan.kind) {
    case 'remote': {
      return ['warn', 'remote, not covered here; put createMcpProxy in front of it'];
    }

    case 'stdio': {
      return ['warn', 'runs bare, so the model sees every tool; run mcp-contract init'];
    }

    case 'skip': {
      return ['warn', plan.why];
    }

    case 'wrapped': {
      try {
        readWrapConfig(plan.config);
      } catch (error) {
        return ['FAIL', error instanceof Error ? error.message : String(error)];
      }

      if (mode === 'offline') {
        return ['ok', `wrapped by ${plan.config}, record present`];
      }

      if (mode === 'untrusted') {
        return [
          'warn',
          `wrapped by ${plan.config}, record present; not started, for the launch risks below. Read them, then pass --trust-launch to check it live`,
        ];
      }

      const code = await tools.check(plan.config, expandEnv(env));

      return code === 0 ? ['ok', 'matches the live server'] : ['FAIL', 'differs from the live server, above'];
    }
  }
}
