#!/usr/bin/env node
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { parseJsonc, recordAt } from 'mcp-contract';
import type { Definition, Json } from 'mcp-contract';
import { z } from 'zod';
import { compile } from './compile';
import type { CompiledPolicy, CompileResult, Contract, Contracts, Diagnostic } from './compile';
import { DEPLOYMENT_CONFIG, diffDeployment, fromConfig } from './config';
import type { DeploymentChange, DeploymentConfig } from './config';
import { diffPolicy, introducesAccess } from './diff';
import type { AccessDiff } from './diff';
import { formatDiff } from './diff-report';
import { runPolicyTests } from './policy-tests';
import type { PolicyTestResult } from './policy-tests';
import { parsePolicy } from './policy';
import type { Identity, MatchedRule, Policy } from './policy';
import { VERIFIED_CLAIMS } from './identity';
import { anObject } from './shapes';

/**
 * Questions a policy cannot answer by being read.
 *
 * `check` compiles the policy against the recorded contracts exactly as the
 * proxy does at boot, without booting it, and prints what each role reaches.
 * `explain` answers "why can Alice do this", which only the rules that
 * produced a decision can answer. `test` holds the policy to what people
 * wrote down they should reach, and `diff` says who gains or loses access
 * between two versions of it.
 *
 * Deliberately no colour library and no argument parser. `node:util` has one,
 * and a dependency here would be a dependency in every install of the package.
 */

const USAGE = `mcp-authz — check, explain and compare a policy without running a server

  mcp-authz check <policy> [--contracts <dir>] [--json]
  mcp-authz explain <policy> --identity <file>|- [--contracts <dir>]
  mcp-authz explain <policy> --role <role> [--contracts <dir>]
  mcp-authz test <policy> [--tests <file>] [--contracts <dir>] [--json]
  mcp-authz diff <policy> --base <ref|file> [--no-new-access]
                 [--format text|json|markdown|sarif] [--contracts <dir>] [--base-contracts <dir>]
                 [--config <file> --base-config <file> [--no-trust-boundary-changes]]
  mcp-authz serve [<config>]

Files
  <policy>          a policy document: .json or .jsonc, or a .ts/.js module whose
                    default export is the document or a definePolicy() result
  --contracts       the directory holding <server>.schema.json for each server
                    the policy prices, as mcp-contract record writes them.
                    Defaults to ./contracts beside the policy.
  --identity        an Identity, or a decoded token payload (iss, sub, email,
                    email_verified, hd). Use - to read it from stdin.
  --tests           who should reach what: {"tests": [{"name", "identity",
                    "expect": {"cases/get_case": "allow"}}]}. Defaults to
                    mcp-authz.tests.json beside the policy.
  --base            the policy to compare against: a file, or a git ref to read
                    this same .json/.jsonc policy and its contracts from.
  --no-new-access   fail unless the analysis finished and nobody gained access.
                    Policy decisions only: it cannot see an upstream changing
                    behaviour or an identity provider changing claims.
  --config, --base-config
                    two deployment configs to compare as well. A change to the
                    URL, login, a server's URL or credential reference, audit or
                    code mode is a trust-boundary change; --no-trust-boundary-changes
                    fails on one.
  <config>          for serve: mcp-authz.config.{ts,mts,js,mjs,json} in the
                    current directory unless named. Its policy and contracts are
                    read relative to it, and secrets from the environment.

Recording a server is mcp-contract's job:
  npx -y mcp-contract record contracts/payments.jsonc --url <url>

Exit codes
  0  the policy compiles (warnings included), every test passes, and with
     --no-new-access nobody gains access
  1  otherwise: the output says which line or which change
`;

/** Commands that live in mcp-contract, answered before parsing so their flags reach no error first. */
const CONTRACT_COMMANDS = new Set(['record', 'tools', 'list', 'approve', 'wrap', 'init', 'doctor']);

export function main(argv: ReadonlyArray<string>): number | Promise<number> {
  if (argv[0] !== undefined && CONTRACT_COMMANDS.has(argv[0])) {
    return refuse(`${argv[0]} is in mcp-contract: npx -y mcp-contract ${argv[0]} --help`);
  }

  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      contracts: { type: 'string' },
      identity: { type: 'string' },
      role: { type: 'string' },
      tests: { type: 'string' },
      base: { type: 'string' },
      'base-contracts': { type: 'string' },
      'no-new-access': { type: 'boolean' },
      format: { type: 'string' },
      config: { type: 'string' },
      'base-config': { type: 'string' },
      'no-trust-boundary-changes': { type: 'boolean' },
      json: { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  });

  const [command, path] = positionals;

  if (values.help === true || command === undefined) {
    process.stdout.write(USAGE);

    return values.help === true ? 0 : 1;
  }

  const known = COMMAND.safeParse(command);

  if (!known.success) {
    process.stderr.write(`Unknown command '${command}'.\n\n${USAGE}`);

    return 1;
  }

  if (known.data === 'serve') {
    return serveCommand(path);
  }

  if (path === undefined) {
    return refuse(`${command} needs a path to a policy.`);
  }

  return dispatch(known.data, path, values);
}

const COMMAND = z.enum(['check', 'explain', 'test', 'diff', 'serve']);

type Flags = {
  contracts?: string;
  identity?: string;
  role?: string;
  tests?: string;
  base?: string;
  'base-contracts'?: string;
  'no-new-access'?: boolean;
  format?: string;
  config?: string;
  'base-config'?: string;
  'no-trust-boundary-changes'?: boolean;
  json?: boolean;
};

function dispatch(
  command: Exclude<z.infer<typeof COMMAND>, 'serve'>,
  path: string,
  flags: Flags,
): Promise<number> {
  switch (command) {
    case 'diff': {
      return diffCommand(path, flags);
    }

    case 'test': {
      return testCommand(path, flags);
    }

    default: {
      return run(command, path, flags);
    }
  }
}

async function compileAt(path: string, contracts: string | undefined): Promise<CompileResult> {
  const policy = await loadPolicy(path);

  return compile({ policy, contracts: loadContracts(policy, path, contracts) });
}

async function run(command: 'check' | 'explain', path: string, flags: Flags): Promise<number> {
  const result = await compileAt(path, flags.contracts);

  if (command === 'check') {
    return check(result, flags.json === true);
  }

  if (!result.ok) {
    printDiagnostics(result.diagnostics);

    return 1;
  }

  if (flags.role !== undefined) {
    return explainRole(result.value, flags.role);
  }

  if (flags.identity === undefined) {
    return refuse('explain needs --identity <file> (or - for stdin), or --role <role>.');
  }

  return explainIdentity(result.value, readIdentity(flags.identity));
}

const EXPECTATIONS = z.object({
  $schema: z.string().optional(),
  tests: z.array(
    z.object({
      name: z.string().min(1),
      identity: z.custom<Definition>((value) => PLAIN_OBJECT.safeParse(value).success),
      expect: z.record(z.string(), z.enum(['allow', 'require-approval', 'deny'])),
    }),
  ),
});

async function testCommand(path: string, flags: Flags): Promise<number> {
  const result = await compileAt(path, flags.contracts);

  if (!result.ok) {
    printDiagnostics(result.diagnostics);

    return 1;
  }

  const suite = readJson(
    flags.tests ?? join(dirname(path), 'mcp-authz.tests.json'),
    EXPECTATIONS,
    'A tests file is {"tests": [{"name", "identity", "expect": {"<server>/<label>": "allow" | "require-approval" | "deny"}}]}.',
  );

  const results = runPolicyTests(
    result.value,
    suite.tests.map((test) => ({
      name: test.name,
      identity: identityFrom(test.identity),
      expect: test.expect,
    })),
  );

  const failed = results.filter((outcome) => outcome.failures.length > 0).length;

  process.stdout.write(flags.json === true ? `${JSON.stringify(results, null, 2)}\n` : testReport(results));

  return failed > 0 ? 1 : 0;
}

function testReport(results: ReadonlyArray<PolicyTestResult>): string {
  const failed = results.filter((outcome) => outcome.failures.length > 0).length;

  const lines = results.flatMap(({ name, failures }) => [
    `  ${failures.length === 0 ? '✓' : '✗'} ${name}`,
    ...failures.map(({ capability, expected, actual }) => {
      const why =
        actual.effect === 'deny' ? ` (${[actual.reason, actual.rule].filter(Boolean).join(', rule ')})` : '';

      return `      ${capability}  expected ${expected}, got ${actual.effect}${why}`;
    }),
  ]);

  return `${lines.join('\n')}\n\n  ${results.length - failed} passed, ${failed} failed\n`;
}

const FORMAT = z.enum(['text', 'json', 'markdown', 'sarif']);

async function diffCommand(path: string, flags: Flags): Promise<number> {
  if (flags.base === undefined) {
    return refuse('diff needs --base <git ref or policy file>.');
  }

  const format = FORMAT.safeParse(flags.format ?? 'text');

  if (!format.success) {
    return refuse('--format is one of text, json, markdown, sarif.');
  }

  const before = await compileBase(flags.base, path, flags);
  const after = await compileAt(path, flags.contracts);

  if (!before.ok || !after.ok) {
    process.stderr.write(
      `The ${before.ok ? '' : 'base '}policy does not compile, so nothing can be compared.\n`,
    );
    printDiagnostics(before.ok ? after.diagnostics : before.diagnostics);

    return 1;
  }

  const diff = diffPolicy(before.value, after.value);

  if (boundaryGateUnchecked(flags)) {
    process.stderr.write(
      '--no-trust-boundary-changes needs --config and --base-config: without both there is no deployment to check.\n',
    );

    return 1;
  }

  const deployment = await deploymentChanges(flags);

  process.stdout.write(
    formatDiff(
      {
        diff,
        before: before.value.provenance,
        after: after.value.provenance,
        policyPath: path,
        noNewAccess: flags['no-new-access'] === true,
        deployment,
      },
      format.data,
    ),
  );

  return gateFails(flags, diff, deployment) ? 1 : 0;
}

/** Whether the trust-boundary gate was asked for without two deployments to compare: it would pass unchecked. */
function boundaryGateUnchecked(flags: Flags): boolean {
  return (
    flags['no-trust-boundary-changes'] === true &&
    (flags.config === undefined || flags['base-config'] === undefined)
  );
}

/** Whether a gate the caller asked for fails: new access, or a moved trust boundary. */
function gateFails(flags: Flags, diff: AccessDiff, deployment: ReadonlyArray<DeploymentChange>): boolean {
  const newAccess = flags['no-new-access'] === true && introducesAccess(diff);

  const movedBoundary =
    flags['no-trust-boundary-changes'] === true && deployment.some((change) => change.trustBoundary);

  return newAccess || movedBoundary;
}

async function deploymentChanges(flags: Flags): Promise<Array<DeploymentChange>> {
  if (flags.config === undefined && flags['base-config'] === undefined) {
    return [];
  }

  if (flags.config === undefined || flags['base-config'] === undefined) {
    throw new Error('Comparing deployments needs both --config and --base-config.');
  }

  const [before, after] = [await loadConfig(flags['base-config']), await loadConfig(flags.config)];

  return diffDeployment(before, after);
}

/** The base as a file, or this policy and its contracts as they were at a git ref. */
async function compileBase(base: string, path: string, flags: Flags): Promise<CompileResult> {
  if (existsSync(base)) {
    return compileAt(base, flags['base-contracts']);
  }

  const checkout = mkdtempSync(join(tmpdir(), 'mcp-authz-base-'));

  // A module imports mcp-authz from the project, so its copy sits beside it, under a name nothing else uses.
  const policyFile = /\.jsonc?$/u.test(path)
    ? join(checkout, basename(path))
    : join(dirname(path), `.${basename(checkout)}-${basename(path)}`);

  try {
    writeFileSync(policyFile, policyAt(base, path));

    const servers = [...(await loadPolicy(policyFile)).servers.keys()];
    const recorded = flags.contracts ?? join(dirname(path), 'contracts');

    return await compileAt(
      policyFile,
      contractsAt(base, { servers, recorded, into: join(checkout, 'contracts') }),
    );
  } finally {
    rmSync(checkout, { recursive: true, force: true });
    rmSync(policyFile, { force: true });
  }
}

/**
 * The policy file as it was at `ref`. Only that file comes out of git, so a
 * module that imports anything but mcp-authz and Node is refused: its imports
 * would load as they are now, and the diff would compare the old policy
 * against today's roles.
 */
function policyAt(ref: string, path: string): string {
  const text = gitShow(ref, path);

  const local = [...text.matchAll(/(?:from|import)\s*\(?\s*['"]([^'"]+)['"]/gu)]
    .map(([, specifier = '']) => specifier)
    .find((specifier) => !/^(?:mcp-authz(?:\/|$)|node:)/u.test(specifier));

  if (local !== undefined) {
    throw new Error(
      `${path} imports ${local}, which diff --base <ref> cannot read as it was at ${ref}. Check the base out and pass --base the file.`,
    );
  }

  return text;
}

/** Each server's contract as it was at `base`, copied out of git into `into`. */
function contractsAt(
  base: string,
  { servers, recorded, into }: { servers: ReadonlyArray<string>; recorded: string; into: string },
): string {
  mkdirSync(into);

  for (const server of servers) {
    const file = join(recorded, `${server}.schema.json`);

    // A contract the base never had is the compiler's to report.
    if (existsAt(base, file)) {
      writeFileSync(join(into, `${server}.schema.json`), gitShow(base, file));
    }
  }

  return into;
}

function gitShow(ref: string, file: string): string {
  try {
    return execFileSync('git', ['show', `${ref}:./${basename(file)}`], {
      cwd: dirname(resolve(file)),
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
  } catch {
    throw new Error(`Could not read ${file} at ${ref}: is it a git ref, and did the file exist there?`);
  }
}

function existsAt(ref: string, file: string): boolean {
  try {
    gitShow(ref, file);

    return true;
  } catch {
    return false;
  }
}

const CONFIG_NAMES = ['ts', 'mts', 'js', 'mjs', 'json'].map((extension) => `mcp-authz.config.${extension}`);

/** The config at `path`, or the first mcp-authz.config.* in the current directory. */
export function findConfig(path: string | undefined): string {
  const found = path ?? CONFIG_NAMES.find((name) => existsSync(name));

  if (found === undefined) {
    throw new Error(`No deployment config: name one, or add ${CONFIG_NAMES.join(', ')} here.`);
  }

  return found;
}

/** A JSON config, or a module whose default export is `defineConfig({...})`. A module runs: load only one you trust. */
export async function loadConfig(path: string): Promise<DeploymentConfig> {
  const parsed = DEPLOYMENT_CONFIG.safeParse(
    path.endsWith('.json') ? JSON.parse(readFileSync(path, 'utf8')) : await configModule(path),
  );

  if (!parsed.success) {
    throw new Error(`${path} is not a deployment config:\n${z.prettifyError(parsed.error)}`);
  }

  return parsed.data;
}

async function configModule(path: string) {
  const loaded = POLICY_MODULE.safeParse(await import(pathToFileURL(resolve(path)).href));

  if (!loaded.success) {
    throw new Error(`${path} must default-export defineConfig({...}).`);
  }

  return loaded.data.default;
}

/** `mcp-authz.policy.ts` when there is one, else the JSON document. */
function defaultPolicy(dir: string): string {
  return existsSync(join(dir, 'mcp-authz.policy.ts')) ? 'mcp-authz.policy.ts' : 'mcp-authz.policy.json';
}

async function serveCommand(path: string | undefined): Promise<number> {
  const at = findConfig(path);
  const config = await loadConfig(at);
  const base = dirname(at);

  const result = await compileAt(
    join(base, config.policy ?? defaultPolicy(base)),
    join(base, config.contracts ?? 'contracts'),
  );

  printDiagnostics(result.diagnostics);

  if (!result.ok) {
    return 1;
  }

  const handler = await fromConfig({
    config,
    compiled: result.value,
    env: process.env,
    onWarnings: printDiagnostics,
  });

  // An optional peer: check, test and diff never need it, so only serve loads it.
  const { listenMcp } = await import('./node').catch((error: unknown) => {
    throw new Error('serve needs @modelcontextprotocol/node: npm install @modelcontextprotocol/node', {
      cause: error,
    });
  });

  await listenMcp(handler, {
    port: config.port ?? 8000,
    name: 'mcp-authz',
    info: { bundle: result.value.provenance.bundleDigest, servers: Object.keys(config.servers).join(', ') },
  });

  return 0;
}

function refuse(message: string): number {
  process.stderr.write(`${message}\n`);

  return 1;
}

/** A definePolicy() result: a function carrying the document it was made from. */
function isPolicy(value: unknown): value is Policy {
  return typeof value === 'function' && 'document' in value && 'analysis' in value;
}

const POLICY_MODULE = z.object({ default: z.unknown() });

/** An object, which parsePolicy checks field by field: a module's document may leave a field undefined. */
const DOCUMENT_EXPORT = z.custom<Json>(
  (value) => anObject.safeParse(value).success,
  'The default export must be a policy document.',
);

/** A JSON or JSONC document, or a module whose default export is one, or a definePolicy() result. */
export async function loadPolicy(path: string): Promise<Policy> {
  if (/\.jsonc?$/u.test(path)) {
    return parsePolicy(parseJsonc(readFileSync(path, 'utf8')));
  }

  const loaded = POLICY_MODULE.safeParse(await import(pathToFileURL(resolve(path)).href));

  if (!loaded.success) {
    throw new Error(`${path} must default-export a policy document or a definePolicy() result.`);
  }

  const exported = loaded.data.default;

  return isPolicy(exported) ? exported : parsePolicy(DOCUMENT_EXPORT.parse(exported));
}

/** Each priced server's record, from `<dir>/<server>.schema.json`. A missing one is the compiler's to report. */
export function loadContracts(policy: Policy, policyPath: string, dir: string | undefined): Contracts {
  const base = dir ?? join(dirname(policyPath), 'contracts');

  return Object.fromEntries(
    [...policy.servers.keys()].flatMap((server): Array<[string, Contract]> => {
      const file = join(base, `${server}.schema.json`);

      return existsSync(file) ? [[server, recordAt(file)]] : [];
    }),
  );
}

function check(result: Awaited<ReturnType<typeof compile>>, json: boolean): number {
  if (json) {
    process.stdout.write(
      `${JSON.stringify(
        result.ok
          ? {
              ok: true,
              provenance: result.value.provenance,
              matrix: result.value.matrix(),
              tokens: result.value.tokens(),
              diagnostics: result.diagnostics,
            }
          : { ok: false, diagnostics: result.diagnostics },
        null,
        2,
      )}\n`,
    );

    return result.ok ? 0 : 1;
  }

  if (!result.ok) {
    printDiagnostics(result.diagnostics);

    return 1;
  }

  const compiled = result.value;
  const { policy, provenance } = compiled;

  const capabilities = [...compiled.servers.values()].reduce(
    (sum, server) => sum + server.capabilities.size,
    0,
  );

  process.stdout.write(
    `  ok  ${plural(policy.roles.size, 'role')}, ${plural(policy.permissions.length, 'permission')}, ` +
      `${plural(compiled.servers.size, 'server')}, ${plural(capabilities, 'capability', 'capabilities')}\n`,
  );
  process.stdout.write(`  bundle  ${provenance.bundleDigest}\n`);

  const rows = compiled.matrix();

  if (rows.length > 0) {
    process.stdout.write('\nWho reaches what\n');
    process.stdout.write(
      table(
        rows.map((row) => [
          row.role,
          row.server,
          row.label,
          row.permission,
          row.effect === 'allow' ? '' : 'needs approval',
        ]),
      ),
    );
  }

  const tokens = compiled.tokens();

  if (tokens.length > 0) {
    process.stdout.write("\nWhat each role puts in the model's context\n");
    process.stdout.write(
      table(tokens.map((row) => [row.role, row.server, plural(row.tools, 'tool'), `~${row.tokens} tokens`])),
    );
  }

  printDiagnostics(result.diagnostics);

  return 0;
}

const HEADINGS = { error: 'Errors', warning: 'Warnings', note: 'Notes' } as const;

function printDiagnostics(diagnostics: ReadonlyArray<Diagnostic>): void {
  for (const severity of ['error', 'warning', 'note'] as const) {
    const found = diagnostics.filter((diagnostic) => diagnostic.severity === severity);

    if (found.length === 0) {
      continue;
    }

    const stream = severity === 'error' ? process.stderr : process.stdout;

    stream.write(`\n${HEADINGS[severity]}\n`);

    for (const diagnostic of found) {
      stream.write(`  ${diagnostic.code}  ${diagnostic.message}\n`);
    }
  }
}

function explainRole(compiled: CompiledPolicy, role: string): number {
  if (!compiled.policy.roles.has(role)) {
    return refuse(`There is no role '${role}'. Roles: ${[...compiled.policy.roles.keys()].join(', ')}.`);
  }

  const rows = compiled.matrix().filter((row) => row.role === role);

  process.stdout.write(`${role}\n\nPermissions\n  ${list([...(compiled.policy.roles.get(role) ?? [])])}\n`);
  process.stdout.write('\nCapabilities\n');
  process.stdout.write(
    rows.length > 0
      ? table(
          rows.map((row) => [
            row.server,
            row.label,
            row.permission,
            row.effect === 'allow' ? '' : 'needs approval',
          ]),
        )
      : '  none\n',
  );

  const holders = compiled.policy.document.rules.filter((rule) => rule.role.includes(role));

  process.stdout.write(
    `\nGiven by\n  ${list(holders.map((rule) => `${rule.id}  ${describe(rule.match)}`))}\n`,
  );

  return 0;
}

function explainIdentity(compiled: CompiledPolicy, identity: Identity): number {
  const { principal, matched, deniedBy, boundedBy = [] } = compiled.policy.explain(identity);

  process.stdout.write(`${identity.email ?? identity.sub}\n\nMatched rules\n`);

  if (matched.length === 0) {
    process.stdout.write('  none, so this caller holds nothing\n');
  }

  for (const rule of matched) {
    process.stdout.write(
      `  ${rule.id}  ${describe(rule.match)} -> ${rule.deny ? 'DENY' : rule.roles.join(', ')}\n`,
    );
  }

  if (deniedBy) {
    process.stdout.write(`\nRule ${deniedBy.id} denies, which empties the grant whatever else matched.\n`);
  }

  for (const boundary of boundedBy) {
    process.stdout.write(`\nBoundary ${boundary.id} caps the grant to: ${list(boundary.allow)}\n`);
  }

  process.stdout.write(`\nEffective roles\n  ${list(principal.roles)}\n`);
  const permissions = principal.permissions.map((p) => (p === '*' ? '* (every permission)' : p));
  process.stdout.write(`\nPermissions\n  ${list(permissions)}\n`);

  const decisions = [...compiled.servers.values()].flatMap((server) =>
    [...server.capabilities.values()].map((capability) => {
      const decision = compiled.decide(identity, server.name, capability.label);

      return [
        server.name,
        capability.label,
        decision.effect === 'deny' ? `deny (${decision.reason})` : decision.effect,
      ];
    }),
  );

  if (decisions.length > 0) {
    process.stdout.write('\nCapabilities\n');
    process.stdout.write(table(decisions));
  }

  return 0;
}

/** Every field of a match, so a rule that matched on two things reads as two. */
function describe(match: MatchedRule['match']): string {
  const { claim = {}, ...fields } = match;

  const described = [
    ...Object.entries(fields).map(([field, value]) => `${field}=${value}`),
    ...Object.entries(claim).map(([path, want]) => `${path}=${want}`),
  ];

  return described.length > 0 ? described.join(' and ') : 'every caller';
}

function table(rows: ReadonlyArray<ReadonlyArray<string>>): string {
  const widths = rows.reduce<Array<number>>(
    (max, row) => row.map((cell, index) => Math.max(max[index] ?? 0, cell.length)),
    [],
  );

  return rows
    .map(
      (row) =>
        `  ${row
          .map((cell, index) => cell.padEnd(widths[index] ?? 0))
          .join('  ')
          .trimEnd()}\n`,
    )
    .join('');
}

function plural(count: number, one: string, many = `${one}s`): string {
  return `${count} ${count === 1 ? one : many}`;
}

function list(values: ReadonlyArray<string>): string {
  return values.length > 0 ? values.join('\n  ') : 'none';
}

/** An object, checked with z.record but kept as it is: z.record's copy drops a key named __proto__. */
const PLAIN_OBJECT = z.record(z.string(), z.unknown());

const OBJECT = z.custom<Definition>((value) => PLAIN_OBJECT.safeParse(value).success);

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
  client: TEXT,
  client_id: TEXT,
  azp: TEXT,
  claims: z.union([OBJECT, NOTHING]).optional(),
});

/**
 * An Identity as written, or a decoded token payload.
 *
 * This mirrors what the verifier produces, for a caller who has not been
 * verified: `explain` answers a what-if, so it trusts the file it was handed.
 */
export function readIdentity(path: string): Identity {
  return identityFrom(readJson(path, OBJECT, 'Identity must be an object.'));
}

export function identityFrom(payload: Definition): Identity {
  const token = TOKEN.parse(payload);
  const issuer = token.issuer ?? token.iss;

  if (issuer === undefined || token.sub === undefined) {
    throw new Error("Identity needs an issuer ('iss') and a subject ('sub').");
  }

  const identity: Identity = {
    issuer,
    sub: token.sub,
    emailVerified: token.emailVerified === true || token.email_verified === true,
    claims: VERIFIED_CLAIMS.parse(token.claims ?? payload),
  };

  // As the verifier reads a client: client_id, else azp.
  const optional = {
    email: token.email,
    domain: token.domain ?? token.hd,
    client: token.client ?? token.client_id ?? token.azp,
  };

  return Object.assign(
    identity,
    Object.fromEntries(Object.entries(optional).filter(([, value]) => value !== undefined)),
  );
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
