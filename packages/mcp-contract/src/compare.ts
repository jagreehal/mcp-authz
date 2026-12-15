import { INSTRUCTIONS } from './definitions';
import type { Definition } from './definitions';
import { changes, finding } from './drift';
import type { Finding } from './drift';
import { PACKAGE, pinOf } from './package-pin';
import type { PackagePin } from './package-pin';
import { lookalikes } from './signals';

/** A server as recorded or as listed: each tool's definition, its instructions and the package it runs. */
export type Listing = ReadonlyMap<string, Definition>;

/** Which tools a config shows: as `check` reads it. Neither list compares two records as they are. */
export type Exposure = {
  allow?: ReadonlyArray<string> | undefined;
  deny?: ReadonlyArray<string> | undefined;
};

const SERVER_ENTRIES = new Set([INSTRUCTIONS, PACKAGE]);

export function toolsOf(listing: Listing): Array<string> {
  return [...listing.keys()].filter((key) => !SERVER_ENTRIES.has(key));
}

/**
 * How a live listing differs from a recorded one. With a config's allow or
 * deny list, each finding says what the change means for the tools `wrap`
 * shows; without, as `diff` and `history` compare two records, it says what
 * changed.
 */
export function compareListings(recorded: Listing, live: Listing, exposure: Exposure = {}): Array<Finding> {
  const before = toolsOf(recorded);
  const after = toolsOf(live);
  const everyName = new Set([...before, ...after]);
  const listed = exposure.allow ?? exposure.deny;
  const key = exposure.allow === undefined ? 'deny' : 'allow';

  return [
    ...(listed ?? [])
      .filter((name) => !after.includes(name))
      .map((name) =>
        finding({
          severity: 'breaking',
          change: 'missing',
          subject: name,
          meaning: `in "${key}", but the server has no such tool`,
        }),
      ),
    ...after
      .filter((name) => !recorded.has(name))
      .map((name) =>
        added(
          name,
          exposure,
          lookalikes(name, everyName).map((other) => `looks like ${other}`),
        ),
      ),
    ...before
      .filter((name) => !live.has(name))
      .map((name) =>
        finding({
          severity: 'breaking',
          change: 'removed',
          subject: name,
          meaning: listed ? 'recorded, but the server no longer offers it' : 'removed',
        }),
      ),
    ...after.flatMap((name) =>
      changes(name, { recorded: recorded.get(name), live: live.get(name) ?? {} }, stateOf(name, exposure)),
    ),
    ...changes(
      'server instructions',
      { recorded: recorded.get(INSTRUCTIONS) ?? {}, live: live.get(INSTRUCTIONS) ?? {} },
      listed === undefined ? undefined : 'removed by wrap',
    ),
    ...packageChange(pinOf(recorded), pinOf(live)),
  ];
}

/** A pin that moved between two records: a new release, or worse, new contents under the same one. */
function packageChange(before: PackagePin | undefined, after: PackagePin | undefined): Array<Finding> {
  if (before !== undefined && after === undefined) {
    return [
      finding({
        severity: 'dangerous',
        change: 'removed',
        subject: `package ${before.name}`,
        meaning: `no longer pinned to ${before.name}@${before.version}, so the release and its contents go unchecked`,
      }),
    ];
  }

  if (before === undefined && after !== undefined) {
    return [
      finding({
        severity: 'additive',
        change: 'added',
        subject: `package ${after.name}`,
        meaning: `now pinned to ${after.name}@${after.version}`,
      }),
    ];
  }

  if (before === undefined || after === undefined || before.integrity === after.integrity) {
    return [];
  }

  const subject = `package ${after.name}`;

  const fields = [
    { field: 'version', was: before.version, now: after.version },
    { field: 'integrity', was: before.integrity, now: after.integrity },
  ];

  return [
    before.version === after.version && before.name === after.name
      ? {
          ...finding({
            severity: 'dangerous',
            change: 'changed',
            subject,
            meaning: `${after.version} has different contents in each record`,
          }),
          fields,
        }
      : {
          ...finding({
            severity: 'additive',
            change: 'changed',
            subject,
            meaning: `runs ${after.name}@${after.version}, was ${before.name}@${before.version}`,
          }),
          fields,
        },
  ];
}

// With a deny list, a new tool is shown to the model unread. A new skill is
// hidden by wrap until it is recorded, whichever list the config keeps.
function added(name: string, { allow, deny }: Exposure, signals: Array<string>): Finding {
  if (isSkill(name) && (allow !== undefined || deny !== undefined)) {
    return finding({
      severity: 'additive',
      change: 'added',
      subject: name,
      meaning: 'new since last saved; hidden by wrap until you approve it',
      signals,
    });
  }

  if (allow !== undefined) {
    return finding({
      severity: 'additive',
      change: 'added',
      subject: name,
      meaning: 'new since last saved; hidden, since it is not in "allow"',
      signals,
    });
  }

  if (deny !== undefined) {
    return finding({
      severity: 'dangerous',
      change: 'added',
      subject: name,
      meaning: 'new since last saved; shown, since it is not in "deny"',
      signals,
    });
  }

  return finding({ severity: 'additive', change: 'added', subject: name, meaning: 'added', signals });
}

function stateOf(name: string, { allow, deny }: Exposure): string | undefined {
  if (allow === undefined && deny === undefined) {
    return undefined;
  }

  const shown = allow === undefined ? deny?.includes(name) !== true : allow.includes(name);

  return shown || isSkill(name) ? 'hidden by wrap' : 'not in use';
}

function isSkill(label: string): boolean {
  return label.startsWith('skill:');
}

/**
 * Signals for tools new in one server that share a name, or a lookalike, with
 * a tool of another: a client that routes by name can reach the wrong one.
 */
export function crossServerSignals(
  results: ReadonlyArray<{ target: string; findings: Array<Finding>; tools: ReadonlyArray<string> }>,
): void {
  for (const result of results) {
    for (const item of result.findings.filter((f) => f.change === 'added')) {
      for (const other of results.filter((r) => r !== result)) {
        if (other.tools.includes(item.subject)) {
          item.signals.push(`same name as a tool of ${other.target}`);
        }

        for (const lookalike of lookalikes(item.subject, other.tools)) {
          item.signals.push(`looks like ${lookalike} of ${other.target}`);
        }
      }
    }
  }
}
