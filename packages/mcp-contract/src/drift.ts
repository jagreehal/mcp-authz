/**
 * How much a change to a recorded definition matters, for a report.
 *
 * Enforcement does not read this: `wrap` and `createMcpProxy` hide every
 * changed capability until it is re-recorded, whatever its severity. Severity
 * orders the report and lets CI choose what fails the build.
 *
 * - dangerous: more can reach the server or the model than was approved: an
 *   input that accepts more, reworded text the model reads, a withdrawn
 *   promise such as `readOnlyHint`, or a gap in the record.
 * - breaking: something that worked stops: a capability removed, an input that
 *   rejects calls it took, an output shaped differently.
 * - additive: nothing approved changed for the worse, such as a new tool,
 *   which stays unreachable until someone prices it.
 */
import { changedFields, isDefinition, reveal, suspicious } from './definitions';
import type { Definition } from './definitions';
import { compareProse, compareSchemas, JSON_VALUE } from './schema-change';
import type { Direction, SchemaChange } from './schema-change';

export type Severity = 'additive' | 'breaking' | 'dangerous';

export type Reason = { severity: Severity; message: string };

/** One entry in a drift report: its lines, and how much it matters. */
export type Finding = { severity: Severity; lines: Array<string> };

const RANK: Record<Severity, number> = { additive: 0, breaking: 1, dangerous: 2 };

/** `--fail-on` read into the least severe difference that fails. `any` is the default. */
export function failOnFrom(value: string | undefined): Severity {
  if (value === undefined || value === 'any') {
    return 'additive';
  }

  if (value === 'breaking' || value === 'dangerous') {
    return value;
  }

  throw new Error(`--fail-on takes any, breaking or dangerous, not '${value}'.`);
}

export function worst(items: ReadonlyArray<{ severity: Severity }>): Severity {
  return items.reduce<Severity>(
    (found, item) => (RANK[item.severity] > RANK[found] ? item.severity : found),
    'additive',
  );
}

/** Worst first, the order a report reads in. */
export function byWorst(a: { severity: Severity }, b: { severity: Severity }): number {
  return RANK[b.severity] - RANK[a.severity];
}

export type Verdict = { summary: string; failed: boolean };

/** Counts by severity, worst first, and whether any reaches `failOn`. */
export function verdict(findings: ReadonlyArray<Finding>, failOn: Severity): Verdict {
  const counts = (['dangerous', 'breaking', 'additive'] as const).flatMap((severity) => {
    const count = findings.filter((f) => f.severity === severity).length;

    return count > 0 ? [`${count} ${severity}`] : [];
  });

  return {
    summary: counts.join(', '),
    failed: findings.some((finding) => RANK[finding.severity] >= RANK[failOn]),
  };
}

// An input that accepts more is more that can reach the server, the change a
// rug pull makes. An output that changes in any way breaks whoever reads it.
// Prose is dangerous either side: the model reads it.
const INPUT: Record<Direction, Severity> = {
  wider: 'dangerous',
  narrower: 'breaking',
  unknown: 'dangerous',
  words: 'dangerous',
};

const OUTPUT: Record<Direction, Severity> = {
  wider: 'breaking',
  narrower: 'breaking',
  unknown: 'breaking',
  words: 'dangerous',
};

// Annotation values that promise something. Withdrawing one breaks no call, and
// is still the change to read first.
const PROMISES = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const satisfies Record<string, boolean>;

/** Why each changed field matters, worst first. */
export function classify(recorded: Definition, live: Definition): Array<Reason> {
  return changedFields(recorded, live)
    .flatMap((field) => reasonsFor(field, { recorded, live }))
    .toSorted(byWorst);
}

function reasonsFor(
  field: string,
  { recorded, live }: { recorded: Definition; live: Definition },
): Array<Reason> {
  if (field === 'inputSchema' || field === 'outputSchema') {
    return schemaReasons(field, { recorded, live });
  }

  if (field === 'annotations') {
    return annotationReasons(annotationsOf(recorded), annotationsOf(live));
  }

  // Description, title, instructions, prompt arguments, a URI template: what
  // the model reads, or what decides what is reached.
  return [{ severity: 'dangerous', message: `${field} changed` }];
}

function schemaReasons(
  field: 'inputSchema' | 'outputSchema',
  { recorded, live }: { recorded: Definition; live: Definition },
): Array<Reason> {
  const cost = field === 'inputSchema' ? INPUT : OUTPUT;

  const reason = (change: SchemaChange): Reason => ({
    severity: cost[change.direction],
    message: `${field}${change.path}: ${change.message}`,
  });

  if (recorded[field] === undefined || live[field] === undefined) {
    // A whole schema that comes or goes still carries prose the model reads.
    const prose = compareProse(
      JSON_VALUE.safeParse(recorded[field]).data,
      JSON_VALUE.safeParse(live[field]).data,
    );

    return [
      { severity: cost.unknown, message: `${field} ${recorded[field] === undefined ? 'added' : 'removed'}` },
      ...prose.map((change) => reason(change)),
    ];
  }

  // Definitions are recorded from JSON; anything else cannot be compared, so it counts as unknown.
  const before = JSON_VALUE.safeParse(recorded[field]);
  const after = JSON_VALUE.safeParse(live[field]);

  if (!before.success || !after.success) {
    return [{ severity: cost.unknown, message: `${field} is not JSON` }];
  }

  const changes = compareSchemas(before.data, after.data);

  if (changes.length === 0) {
    return [{ severity: cost.unknown, message: `${field} changed` }];
  }

  return changes.map((change) => reason(change));
}

/** A definition's annotations, or none when it has none or they are not an object. */
function annotationsOf({ annotations }: Definition): Definition {
  return isDefinition(annotations) ? annotations : {};
}

function annotationReasons(before: Definition, after: Definition): Array<Reason> {
  const reasons: Array<Reason> = [];

  for (const [hint, promise] of Object.entries(PROMISES)) {
    const had = before[hint] === promise;
    const has = after[hint] === promise;

    if (had && !has) {
      reasons.push({ severity: 'dangerous', message: `annotations: no longer claims ${hint}: ${promise}` });
    } else if (!had && has) {
      reasons.push({ severity: 'additive', message: `annotations: now claims ${hint}: ${promise}` });
    }
  }

  for (const other of changedFields(before, after).filter((key) => !Object.hasOwn(PROMISES, key))) {
    reasons.push({ severity: 'dangerous', message: `annotations.${other} changed` });
  }

  return reasons.length > 0 ? reasons : [{ severity: 'additive', message: 'annotations changed' }];
}

/** One line naming the change, one saying what it means. */
export function finding(severity: Severity, head: string, meaning: string): Finding {
  return { severity, lines: [`  ${head}  [${severity}]`, `      ${meaning}`] };
}

/** The findings worst first under a count, and whether any reaches `failOn`. */
export function report(
  title: string,
  findings: ReadonlyArray<Finding>,
  { failOn, next }: { failOn: Severity; next: ReadonlyArray<string> },
): { text: string } & Verdict {
  const { summary, failed } = verdict(findings, failOn);
  const sorted = findings.toSorted(byWorst);
  const lines = [`${title} (${summary}):`, '', ...sorted.flatMap((item) => item.lines), '', ...next];

  if (!failed) {
    lines.push(
      `Nothing reaches --fail-on ${failOn === 'additive' ? 'any' : failOn}, so this passes. What changed stays hidden until it is recorded again.`,
    );
  }

  return { text: `${lines.join('\n')}\n`, summary, failed };
}

/** A finding for a recorded definition that changed, or none when it did not or was never recorded. */
export function changes(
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
export function describeChange(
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
