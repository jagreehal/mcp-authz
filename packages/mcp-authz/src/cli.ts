#!/usr/bin/env node
import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { changes, failOnFrom, finding, INSTRUCTIONS, missingDefinitions, report } from 'mcp-contract';
import type { Definition, Finding, Severity } from 'mcp-contract';
import { z } from 'zod';
import { definePolicy, reconcile } from './policy';
import type { Identity, MatchedRule, PolicySpec } from './policy';
import { VERIFIED_CLAIMS } from './identity';
import type * as Testing from './testing';

/**
 * Two questions a policy file cannot answer by being read.
 *
 * `check` runs the same reconciliation the server runs at boot, without booting
 * it, so CI catches drift on the pull request rather than on deploy. `explain`
 * answers "why can Alice do this", which nothing else answers at all: the
 * decision carries the permissions, and only `policy.explain` carries the rules
 * that produced them.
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

Files
  <policy.json>     the object you would hand definePolicy
  --capabilities    a .json map, or a .ts/.js module exporting PERMISSIONS,
                    which is what record writes
  --identity        an Identity, or a decoded token payload (iss, sub, email,
                    email_verified, hd). Use - to read it from stdin.

--check and --fail-on
  Each difference is dangerous (more can reach the server or the model:
  a wider input, reworded text, a withdrawn read-only claim), breaking
  (something that worked stops), or additive (a new tool, still unreachable).
  --fail-on any (default), breaking or dangerous sets what exits 1. Whatever
  passes, createMcpProxy hides a changed capability until you record it again.

Exit codes
  0  fine, warnings included
  1  the policy is invalid, or a capability no role can reach
`;

/** Commands that live in mcp-contract, answered before parsing so their flags reach no error first. */
const CONTRACT_COMMANDS = new Set(['tools', 'list', 'approve', 'wrap', 'init', 'doctor']);

export function main(argv: ReadonlyArray<string>): number | Promise<number> {
  if (argv[0] !== undefined && CONTRACT_COMMANDS.has(argv[0])) {
    return refuse(`${argv[0]} is in mcp-contract: npx -y mcp-contract ${argv[0]} --help`);
  }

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
      'fail-on': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  const [command, path] = positionals;

  if (values.help === true || command === undefined) {
    process.stdout.write(USAGE);

    return values.help === true ? 0 : 1;
  }

  return command === 'record'
    ? recordCommand(path, values, failOnFrom(values['fail-on']))
    : policyCommand(command, path, values);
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

  // A policy is JSON; `record` writes wrap configs as JSONC.
  if (policyPath.endsWith('.jsonc')) {
    return refuse(
      `${policyPath} is a wrap config. To compare it with its server, run: mcp-contract check ${policyPath}`,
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
        : [
            finding({
              severity: 'additive',
              change: 'added',
              subject: name,
              meaning: 'never priced, so nobody decided who may reach it',
            }),
          ],
    ),
    ...priced.flatMap((name) =>
      live.names.includes(name)
        ? []
        : [
            finding({
              severity: 'breaking',
              change: 'removed',
              subject: name,
              meaning: 'priced here, but the server no longer offers it',
            }),
          ],
    ),
    // The proxy refuses to boot without a definition for every priced
    // capability, so a record with a gap is a failure here too, not a pass that
    // checked less than it says.
    ...missingDefinitions(
      priced.filter((name) => live.names.includes(name)),
      recorded,
    ).map((name) =>
      finding({
        severity: 'dangerous',
        change: 'missing',
        subject: name,
        meaning: 'priced, but DEFINITIONS has no record of it, so a change would go unseen',
      }),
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

// npm runs a bin through a symlink, so compare real paths, not the link.
if (process.argv[1] !== undefined && realpathSync(process.argv[1]) === import.meta.filename) {
  try {
    process.exitCode = await main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
