import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { expandEnv, findClientConfig, planFor, readServers } from './client-config';
import type { ServerEntry } from './client-config';
import { installSkills } from './skills';
import { readWrapConfig } from './wrap-config';

/**
 * `init` and `doctor`: the client config a project already has, as the place
 * to start from and the thing to check. They drive the `tools` commands
 * rather than repeat them, so those are handed in.
 */
export type ToolCommands = {
  /** `tools --out`: discover a server and save its config, optionally into a client config. */
  save(
    command: ReadonlyArray<string>,
    flags: { out: string; 'client-out'?: string; env: Record<string, string> },
  ): number | Promise<number>;
  /** `tools --check` at `--fail-on any`: 0 when the server matches its record. */
  check(config: string, env: Record<string, string>): Promise<number>;
};

export type InitFlags = {
  from?: string;
  'out-dir'?: string;
  apply?: boolean;
  skills?: boolean;
  'skills-dir'?: string;
};

/**
 * Put wrap in front of the stdio servers a client already runs: one config per
 * server, discovered with the env the client gives it. Remote servers are named
 * with the way to cover them, since wrap cannot sit in front of a URL.
 */
export async function init(flags: InitFlags, tools: ToolCommands): Promise<number> {
  if (flags.skills === true) {
    linkSkills(flags['skills-dir'] ?? join('.claude', 'skills'));
  }

  const source = findClientConfig(flags.from);

  if (source === undefined) {
    if (flags.skills === true) {
      return 0;
    }

    process.stderr.write(
      'No MCP client config found (.mcp.json, .cursor/mcp.json, .vscode/mcp.json or Claude Desktop). Pass --from <file>.\n',
    );

    return 1;
  }

  const servers = readOrSay(source);

  if (servers === undefined) {
    return 1;
  }

  const outDir = flags['out-dir'] ?? 'mcp-authz';
  let code = 0;

  mkdirSync(outDir, { recursive: true });

  for (const [name, entry] of servers) {
    code = Math.max(
      code,
      await initOne({ name, entry }, { source, outDir, apply: flags.apply === true }, tools),
    );
  }

  if (flags.apply !== true) {
    process.stderr.write(`\nRerun with --apply to switch ${source} over.\n`);
  }

  return code;
}

async function initOne(
  { name, entry }: { name: string; entry: ServerEntry },
  where: { source: string; outDir: string; apply: boolean },
  tools: ToolCommands,
): Promise<number> {
  const plan = planFor(name, entry);
  const out = join(where.outDir, `${name}.jsonc`);

  process.stderr.write(`\n${name}: `);

  switch (plan.kind) {
    case 'wrapped': {
      process.stderr.write(`already runs through wrap (${plan.config}).\n`);

      return 0;
    }

    case 'remote': {
      process.stderr.write(
        `remote (${plan.url}). Put createMcpProxy in front of it, or wrap the bridge: ` +
          `mcp-authz tools --out ${out} -- npx -y mcp-remote ${plan.url}\n`,
      );

      return 0;
    }

    case 'skip': {
      process.stderr.write(`skipped: ${plan.why}.\n`);

      return 0;
    }

    case 'stdio': {
      process.stderr.write(`running ${[plan.command, ...plan.args].join(' ')} from ${where.source}\n`);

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

/** The setup checks people otherwise meet one failed command at a time. */
export async function doctor(
  flags: { from?: string; offline?: boolean },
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
    `Node ${process.versions.node}${major >= 24 ? '' : ', but mcp-authz needs 24 or newer'}`,
  );

  const source = findClientConfig(flags.from);
  const servers = source === undefined ? undefined : readOrSay(source);

  if (source === undefined) {
    say('warn', 'no MCP client config found; pass --from <file>');
  } else if (servers === undefined) {
    say('FAIL', `cannot read ${source}`);
  } else {
    say('ok', `reading ${source}`);

    for (const [name, entry] of servers) {
      const [status, line] = await examine({ name, entry }, flags.offline === true, tools);

      say(status, `${name}: ${line}`);
    }
  }

  return results.includes('FAIL') ? 1 : 0;
}

async function examine(
  { name, entry }: { name: string; entry: ServerEntry },
  offline: boolean,
  tools: ToolCommands,
): Promise<[Status, string]> {
  const plan = planFor(name, entry);

  switch (plan.kind) {
    case 'remote': {
      return ['warn', 'remote, not covered here; put createMcpProxy in front of it'];
    }

    case 'stdio': {
      return ['warn', 'runs bare, so the model sees every tool; run mcp-authz init'];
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

      if (offline) {
        return ['ok', `wrapped by ${plan.config}, record present`];
      }

      const code = await tools.check(plan.config, expandEnv(entry.env ?? {}));

      return code === 0 ? ['ok', 'matches the live server'] : ['FAIL', 'differs from the live server, above'];
    }
  }
}
