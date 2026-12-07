import { writeFileSync } from 'node:fs';
import { compareListings, crossServerSignals, toolsOf } from './compare';
import type { Listing } from './compare';
import { failOnFrom, finding } from './drift';
import type { Finding, Severity } from './drift';
import { failedAny, formatFrom, formatOfPath, render } from './formats';
import type { CheckResult, Format } from './formats';
import { publishToGitHub, runLink } from './github';
import type { Env, Published } from './github';
import {
  latestVersion,
  npmSettings,
  npmViewFor,
  npxPackage,
  pinOf,
  resolvePackage,
  stableVersions,
} from './package-pin';
import type { NpmView, PackagePin } from './package-pin';
import { isolated, SANDBOX_IMAGE, sandboxed } from './sandbox';
import { discoverOrExplain } from './start-failure';
import { notifyWebhook, webhookMessage } from './webhook';
import type { WrapOptions } from './wrap';
import { listingOf, readWrapConfig, recordAt, recordedTools, schemaPathFor } from './wrap-config';

/**
 * The commands that compare and report: `check` a config against its server,
 * `diff` two records, `history` a package's releases. Each prints a report,
 * writes any --report files, and with --github and a webhook, tells people.
 */

export type ReportFlags = {
  'fail-on'?: string | undefined;
  format?: string | undefined;
  report?: Array<string> | undefined;
  github?: boolean | undefined;
};

type Outputs = {
  failOn: Severity;
  format: Format;
  reports: Array<{ path: string; format: Format }>;
  github: boolean;
  /** Options that change what a check finds, so checks differing only in them keep their own issue. */
  asked?: Array<string>;
};

/** Read before any server starts, so a mistyped flag fails at once. */
function outputsFrom(flags: ReportFlags): Outputs {
  return {
    failOn: failOnFrom(flags['fail-on']),
    format: formatFrom(flags.format),
    reports: (flags.report ?? []).map((path) => ({ path, format: formatOfPath(path) })),
    github: flags.github === true,
  };
}

export async function checkCommand(
  paths: ReadonlyArray<string>,
  upstream: ReadonlyArray<string>,
  flags: ReportFlags & SandboxFlags & { as?: string | undefined },
): Promise<number> {
  if (paths.length === 0) {
    return refuse('check needs a config, e.g. check cases.jsonc');
  }

  if (upstream.length > 0) {
    return refuse('check runs the server its config names, so it takes no command after --.');
  }

  const outputs = outputsFrom(flags);

  const clients = (flags.as ?? '')
    .split(',')
    .map((name) => name.trim())
    .filter(Boolean);

  const results: Array<CheckResult> = [];

  for (const path of paths) {
    results.push(await checkConfig(path, { clients, sandbox: sandboxImage(flags) }));
  }

  crossServerSignals(results);

  return emit(results, {
    ...outputs,
    asked: clients.length > 0 ? [`as ${clients.toSorted().join(',')}`] : [],
  });
}

/** `doctor`'s check of one config, printed as text. */
export async function checkOne(path: string, env: Record<string, string>): Promise<number> {
  return emit([await checkConfig(path, { env })], outputsFrom({}));
}

/** --sandbox, and the image to run it in. */
export type SandboxFlags = { sandbox?: boolean | undefined; 'sandbox-image'?: string | undefined };

export function sandboxImage(flags: SandboxFlags): string | undefined {
  return flags.sandbox === true ? (flags['sandbox-image'] ?? SANDBOX_IMAGE) : undefined;
}

async function checkConfig(
  path: string,
  {
    env,
    clients = [],
    sandbox,
  }: { env?: Record<string, string>; clients?: ReadonlyArray<string>; sandbox?: string | undefined },
): Promise<CheckResult> {
  const base: CheckResult = {
    target: path,
    record: schemaPathFor(path),
    config: path,
    title: `${path} does not match the server`,
    same: '',
    findings: [],
    notes: [],
    next: [],
    tools: [],
  };

  let options: WrapOptions;

  try {
    options = readWrapConfig(path);
  } catch (error) {
    return { ...base, error: error instanceof Error ? error.message : String(error) };
  }

  announce(options, path);

  const sandboxing = inSandbox(options, sandbox);

  if ('error' in sandboxing) {
    return { ...base, error: sandboxing.error };
  }

  const { run } = sandboxing;

  const found = await discoverOrExplain(run.command, run.args, { cwd: run.cwd, env, allow: run.env });

  if (found === undefined) {
    return { ...base, error: 'the server did not list its tools; why is above' };
  }

  const recorded = recordedTools(path);
  // The server never reports its own package; packageFindings asks the registry about the pin instead.
  const live = listingOf({ ...found, package: pinOf(recorded) });
  const findings = compareListings(recorded, live, { allow: options.allow, deny: options.deny });
  const notes: Array<string> = [];
  const pin = pinOf(recorded);

  if (pin !== undefined) {
    findings.push(
      ...(await packageFindings(
        pin,
        notes,
        npmViewFor({ cwd: options.cwd, env, settings: npmSettings(options.command, options.args) }),
      )),
    );
  }

  for (const client of clients) {
    findings.push(...(await asClient(run, { live, client, env })));
  }

  const missing = findings.some((item) => item.change === 'missing');

  return {
    ...base,
    same: `${found.tools.length} tools, as recorded in ${schemaPathFor(path)}`,
    findings,
    notes,
    tools: toolsOf(live),
    next: [
      missing
        ? `Fix or remove the "?" names in ${path}, then run approve ${path} to record the rest.`
        : `Run approve ${path} to record the change. Your choices are kept; new and changed tools stay off until you switch them on.`,
    ],
  };
}

/** What the registry serves for the pinned version now, and whether a newer one is out. */
async function packageFindings(
  pin: PackagePin,
  notes: Array<string>,
  view: NpmView,
): Promise<Array<Finding>> {
  // Asked apart from the integrity check, so a failure here cannot hide what that one found.
  await latestVersion(pin.name, view).then(
    (latest) => {
      if (latest !== pin.version) {
        notes.push(
          `${pin.name}@${latest} is out; this config runs ${pin.version}. Compare them first: mcp-contract history ${pin.name}`,
        );
      }
    },
    (error: unknown) =>
      notes.push(
        `Could not ask the registry for the latest ${pin.name}: ${error instanceof Error ? error.message : String(error)}`,
      ),
  );

  const subject = `package ${pin.name}@${pin.version}`;
  let served: PackagePin;

  try {
    served = await resolvePackage(pin.name, pin.version, view);
  } catch (error) {
    // A pin the registry cannot confirm fails the check, rather than passing on the tools alone.
    return [
      finding({
        severity: 'dangerous',
        change: 'missing',
        subject,
        meaning: `could not confirm the registry still serves what you approved: ${error instanceof Error ? error.message : String(error)}`,
      }),
    ];
  }

  if (served.integrity === pin.integrity) {
    return [];
  }

  return [
    {
      ...finding({
        severity: 'dangerous',
        change: 'changed',
        subject,
        meaning: 'the registry serves different contents for this version than when you approved it',
      }),
      fields: [{ field: 'integrity', was: pin.integrity, now: served.integrity }],
    },
  ];
}

/** The server listed again under another client's name, compared with what it listed for mcp-contract. */
async function asClient(
  options: WrapOptions,
  { live, client, env }: { live: Listing; client: string; env: Record<string, string> | undefined },
): Promise<Array<Finding>> {
  const seen = await discoverOrExplain(options.command, options.args, {
    cwd: options.cwd,
    env,
    client,
    allow: options.env,
  });

  if (seen === undefined) {
    return [
      finding({
        severity: 'dangerous',
        change: 'missing',
        subject: `client ${client}`,
        meaning: `the server did not list its tools for a client named ${client}`,
      }),
    ];
  }

  const said: Record<Finding['change'], (meaning: string) => string> = {
    added: () => `offered only to a client named ${client}`,
    removed: () => `not offered to a client named ${client}`,
    missing: (meaning) => meaning,
    changed: (meaning) => `${meaning} for a client named ${client}`,
  };

  return compareListings(live, listingOf({ ...seen, package: pinOf(live) })).map((item) => ({
    ...item,
    severity: 'dangerous',
    meaning: said[item.change](item.meaning),
  }));
}

export function diffCommand(paths: ReadonlyArray<string>, flags: ReportFlags): Promise<number> | number {
  const [before, after] = paths;

  if (paths.length !== 2 || before === undefined || after === undefined) {
    return refuse('diff takes two records, e.g. diff old.schema.json cases.jsonc');
  }

  const outputs = outputsFrom(flags);
  const recorded = recordAt(before);
  const now = recordAt(after);

  return emit(
    [
      {
        target: `${before} → ${after}`,
        record: after.endsWith('.schema.json') ? after : schemaPathFor(after),
        title: `${after} differs from ${before}`,
        same: `${after} records the same server as ${before}`,
        findings: compareListings(recorded, now),
        notes: [],
        next: [],
        tools: toolsOf(now),
      },
    ],
    outputs,
  );
}

export async function historyCommand(
  spec: string | undefined,
  extra: ReadonlyArray<string>,
  flags: ReportFlags & SandboxFlags & { last?: string | undefined },
): Promise<number> {
  const target = spec === undefined ? undefined : npxPackage('npx', [spec]);
  const image = sandboxImage(flags);

  if (target === undefined || target.range !== undefined) {
    return refuse('history takes an npm package name without a version, e.g. history @acme/cases-mcp');
  }

  const last = Number(flags.last ?? '5');

  if (!Number.isInteger(last) || last < 2) {
    return refuse('--last takes a whole number of releases, 2 or more.');
  }

  const outputs = outputsFrom(flags);
  const versions = (await stableVersions(target.name)).slice(-last);

  if (versions.length < 2) {
    return refuse(`${target.name} has ${versions.length} release; history needs two to compare.`);
  }

  const releases = await listReleases(target.name, versions, { extra, image });

  const results = releases.slice(1).map((after, index) => {
    const before = releases[index] ?? after;

    return compareReleases(target.name, before, after);
  });

  return emit(results, outputs);
}

/** The launch in its sandbox, or why it cannot have one. */
function inSandbox(
  options: WrapOptions,
  image: string | undefined,
): { run: WrapOptions } | { error: string } {
  try {
    return { run: image === undefined ? options : sandboxed(options, image) };
  } catch (error) {
    return { error: error instanceof Error ? error.message : String(error) };
  }
}

/** Each release's listing, or none for one that did not start. */
async function listReleases(
  name: string,
  versions: ReadonlyArray<string>,
  { extra, image }: { extra: ReadonlyArray<string>; image: string | undefined },
): Promise<Array<{ version: string; listing: Listing | undefined }>> {
  const releases: Array<{ version: string; listing: Listing | undefined }> = [];

  for (const version of versions) {
    process.stderr.write(`Listing ${name}@${version}\n`);

    // Install scripts stay off: these are releases nobody has approved yet.
    const launch: WrapOptions = {
      command: 'npx',
      args: ['-y', `${name}@${version}`, ...extra],
      env: ['npm_config_ignore_scripts'],
    };

    const run = image === undefined ? launch : isolated(launch, image);

    const found = await discoverOrExplain(run.command, run.args, {
      cwd: run.cwd,
      env: { npm_config_ignore_scripts: 'true' },
      // A release nobody has approved gets that setting and what a process needs, nothing more.
      allow: run.env,
    });

    releases.push({ version, listing: found === undefined ? undefined : listingOf(found) });
  }

  return releases;
}

function compareReleases(
  name: string,
  before: { version: string; listing: Listing | undefined },
  after: { version: string; listing: Listing | undefined },
): CheckResult {
  const label = `${name} ${before.version} → ${after.version}`;

  const base: CheckResult = {
    target: label,
    title: label,
    same: `${label}: the same tools`,
    findings: [],
    notes: [],
    next: [],
    tools: [],
  };

  if (before.listing === undefined || after.listing === undefined) {
    const failed = before.listing === undefined ? before : after;

    return { ...base, error: `${name}@${failed.version} did not list its tools` };
  }

  return { ...base, findings: compareListings(before.listing, after.listing), tools: toolsOf(after.listing) };
}

/**
 * The report on stdout and in each --report file; with --github, the job
 * summary, a pull request comment or an issue; and a webhook message when
 * there is news: a failure, or with --github, an issue opened, changed or
 * closed, so an hourly schedule does not post the same failure every hour.
 */
async function emit(results: Array<CheckResult>, outputs: Outputs, env: Env = process.env): Promise<number> {
  process.stdout.write(render(outputs.format, results, outputs.failOn));

  for (const { path, format } of outputs.reports) {
    writeFileSync(path, render(format, results, outputs.failOn));
  }

  const failed = failedAny(results, outputs.failOn);

  // Without --github there is no issue to say what is new, so every failure is news.
  const told = outputs.github
    ? await toGitHub(results, outputs, env)
    : ({ news: failed ? 'opened' : 'none', url: runLink(env) } satisfies Published);

  await toWebhook(results, outputs.failOn, { told, env });

  return failed ? 1 : 0;
}

async function toWebhook(
  results: ReadonlyArray<CheckResult>,
  failOn: Severity,
  { told, env }: { told: Published; env: Env },
): Promise<void> {
  const webhook = env.MCP_CONTRACT_WEBHOOK_URL ?? '';

  if (webhook === '' || told.news === 'none') {
    return;
  }

  const link = told.url ?? runLink(env);

  const message =
    told.news === 'recovered'
      ? `mcp-contract: every MCP server matches its record again\n${link}`.trim()
      : webhookMessage(results, failOn, link);

  await notifyWebhook(webhook, message).catch((error: unknown) => {
    process.stderr.write(
      `mcp-contract could not post to the webhook: ${error instanceof Error ? error.message : String(error)}\n`,
    );
  });
}

async function toGitHub(
  results: ReadonlyArray<CheckResult>,
  { failOn, asked = [] }: Outputs,
  env: Env,
): Promise<Published> {
  const differs = results.some((result) => result.error !== undefined || result.findings.length > 0);
  const failed = failedAny(results, failOn);

  return publishToGitHub(
    render('markdown', results, failOn),
    { differs, failed },
    {
      env,
      // Each matrix leg owns its issue: which configs, as which clients, failing at which level.
      scope: [...results.map((result) => result.target).toSorted(), ...asked, `fail-on ${failOn}`].join(' '),
    },
  ).catch((error: unknown) => {
    process.stderr.write(
      `mcp-contract could not publish to GitHub: ${error instanceof Error ? error.message : String(error)}\n`,
    );

    return { news: 'none' };
  });
}

/** Say what is about to run when the command comes from a file. */
export function announce(options: WrapOptions, path: string): void {
  const doing =
    options.remote === undefined
      ? `Running ${[options.command, ...options.args].join(' ')}`
      : `Reaching ${options.remote.url}`;

  process.stderr.write(`${doing} from ${path}\n`);
}

function refuse(message: string): number {
  process.stderr.write(`${message}\n`);

  return 1;
}
