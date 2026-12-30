import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { extname, relative, sep } from 'node:path';
import { byConcern, report, verdict } from './drift';
import type { Change, Finding, Severity } from './drift';
import { packageVersion } from './package-version';

/**
 * One comparison, in a form every report format reads: a config against its
 * server for `check`, two records for `diff`, two releases for `history`.
 */
export type CheckResult = {
  /** What was compared: a config path, or a label such as `pkg 1.0.0 → 1.1.0`. */
  target: string;
  /** The file holding the record, which SARIF points at. */
  record?: string | undefined;
  /** The config that lists tool names, where SARIF points at a new or missing tool; the record when there is none. */
  config?: string | undefined;
  /** The text report's heading when something differs. */
  title: string;
  /** The line printed when nothing differs. */
  same: string;
  findings: Array<Finding>;
  /** Worth knowing and not a difference: a newer release, a registry that could not be reached. */
  notes: Array<string>;
  /** What to do about the findings, for a person reading text. */
  next: Array<string>;
  /** Tool names the server offers now, to compare servers with each other. */
  tools: ReadonlyArray<string>;
  /** Why the comparison could not run, which fails it whatever --fail-on says. */
  error?: string | undefined;
};

export type Format = 'text' | 'json' | 'sarif' | 'markdown';

const FORMATS: ReadonlyArray<Format> = ['text', 'json', 'sarif', 'markdown'];

export function formatFrom(value: string | undefined): Format {
  const format = FORMATS.find((name) => name === (value ?? 'text'));

  if (format === undefined) {
    throw new Error(`--format takes text, json, sarif or markdown, not '${value}'.`);
  }

  return format;
}

const EXTENSIONS = new Map<string, Format>([
  ['.txt', 'text'],
  ['.json', 'json'],
  ['.sarif', 'sarif'],
  ['.md', 'markdown'],
]);

/** The format a --report file is written in, from its extension. */
export function formatOfPath(path: string): Format {
  const format = EXTENSIONS.get(extname(path).toLowerCase());

  if (format === undefined) {
    throw new Error(`--report ${path}: name it .json, .sarif, .md or .txt, so the format is clear.`);
  }

  return format;
}

export function render(format: Format, results: ReadonlyArray<CheckResult>, failOn: Severity): string {
  switch (format) {
    case 'text': {
      return results.map((result) => text(result, failOn)).join('\n');
    }

    case 'json': {
      return `${JSON.stringify(json(results, failOn), null, 2)}\n`;
    }

    case 'sarif': {
      return `${JSON.stringify(sarif(results), null, 2)}\n`;
    }

    case 'markdown': {
      return markdown(results, failOn);
    }
  }
}

export function failedAny(results: ReadonlyArray<CheckResult>, failOn: Severity): boolean {
  return results.some((result) => result.error !== undefined || verdict(result.findings, failOn).failed);
}

function text(result: CheckResult, failOn: Severity): string {
  const notes = result.notes.map((note) => `${note}\n`).join('');

  if (result.error !== undefined) {
    return `${result.target}: ${result.error}\n${notes}`;
  }

  if (result.findings.length === 0) {
    return `${result.same}\n${notes}`;
  }

  return report(result.title, result.findings, { failOn, next: result.next }).text + notes;
}

function json(results: ReadonlyArray<CheckResult>, failOn: Severity) {
  return {
    tool: 'mcp-contract',
    version: packageVersion(),
    failOn,
    failed: failedAny(results, failOn),
    results: results.map(({ target, record, findings, notes, error }) => ({
      target,
      record,
      error,
      ...verdict(findings, failOn),
      failed: error !== undefined || verdict(findings, failOn).failed,
      notes,
      findings: findings.map(({ severity, change, subject, meaning, reasons, fields, signals }) => ({
        severity,
        change,
        subject,
        meaning,
        reasons,
        fields,
        signals,
      })),
    })),
  };
}

const RULES: Readonly<Record<Change, { id: string; name: string; text: string }>> = {
  changed: {
    id: 'MCPC001',
    name: 'DefinitionChanged',
    text: 'A recorded definition changed since it was approved',
  },
  added: { id: 'MCPC002', name: 'ToolAdded', text: 'The server offers a tool the record does not have' },
  removed: { id: 'MCPC003', name: 'ToolRemoved', text: 'The server no longer offers a recorded tool' },
  missing: {
    id: 'MCPC004',
    name: 'ListedToolMissing',
    text: 'The config names a tool the server does not have',
  },
};

/** A comparison that could not run: a missing config or record, or a server that did not start. */
const FAILED = {
  id: 'MCPC005',
  name: 'CheckFailed',
  text: 'A server could not be checked against its record',
};

const LEVEL: Readonly<Record<Severity, string>> = {
  dangerous: 'error',
  breaking: 'warning',
  additive: 'note',
};

function sarif(results: ReadonlyArray<CheckResult>) {
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'mcp-contract',
            version: packageVersion(),
            informationUri: 'https://jagreehal.github.io/mcp-authz/wrap/',
            rules: [...Object.values(RULES), FAILED].map(({ id, name, text: about }) => ({
              id,
              name,
              shortDescription: { text: about },
            })),
          },
        },
        invocations: [
          {
            executionSuccessful: results.every((result) => result.error === undefined),
            toolExecutionNotifications: results.flatMap((result) =>
              result.error === undefined
                ? []
                : [{ level: 'error', message: { text: `${result.target}: ${result.error}` } }],
            ),
          },
        ],
        results: results.flatMap((result) => [
          ...(result.error === undefined
            ? []
            : [
                {
                  ruleId: FAILED.id,
                  level: 'error',
                  message: { text: `${result.target}: ${result.error}` },
                  locations: locationOf(result.config ?? result.record, ''),
                },
              ]),
          ...result.findings.map((item) => ({
            ruleId: RULES[item.change].id,
            level: LEVEL[item.severity],
            message: {
              text: [
                `${item.subject}: ${item.meaning}`,
                ...item.reasons.map((r) => r.message),
                ...item.signals,
              ].join('. '),
            },
            locations: locationOf(
              item.change === 'changed' || item.change === 'removed'
                ? result.record
                : (result.config ?? result.record),
              item.subject,
            ),
            partialFingerprints: {
              'mcpContract/v1': createHash('sha256')
                .update(JSON.stringify([result.target, item.change, item.subject]))
                .digest('hex'),
            },
          })),
        ]),
      },
    ],
  };
}

/** Where code scanning shows a finding: the line naming it in the file, when the file is there. */
function locationOf(path: string | undefined, subject: string) {
  if (path === undefined || !existsSync(path)) {
    return [];
  }

  const line = readFileSync(path, 'utf8')
    .split('\n')
    .findIndex((row) => row.includes(JSON.stringify(subject)));

  return [
    {
      physicalLocation: {
        artifactLocation: { uri: relative(process.cwd(), path).split(sep).join('/') },
        region: { startLine: line === -1 ? 1 : line + 1 },
      },
    },
  ];
}

/** Starts every comment and issue mcp-contract writes, so it finds its own again. */
export const MARKER = '<!-- mcp-contract -->';

function markdown(results: ReadonlyArray<CheckResult>, failOn: Severity): string {
  const differing = results.filter((result) => result.error !== undefined || result.findings.length > 0);

  const heading =
    differing.length === 0
      ? 'every server matches its record'
      : `${differing.length} of ${results.length} differ from the record`;

  return [
    MARKER,
    `### mcp-contract: ${heading}`,
    '',
    ...results.flatMap((result) => section(result, failOn)),
  ].join('\n');
}

function section(result: CheckResult, failOn: Severity): Array<string> {
  const notes = result.notes.map((note) => `> ${note}`);

  if (result.error !== undefined) {
    return [`#### ❌ ${code(result.target)}`, '', cell(result.error), ...notes, ''];
  }

  if (result.findings.length === 0) {
    return [`- ✅ ${code(result.target)}: ${result.same}`, ...notes, ''];
  }

  const { summary, failed } = verdict(result.findings, failOn);
  const ordered = result.findings.toSorted(byConcern);

  return [
    `#### ${failed ? '❌' : '⚠️'} ${code(result.target)} (${summary})`,
    '',
    '| | Name | Severity | What it means |',
    '| --- | --- | --- | --- |',
    ...ordered.map(
      (item) =>
        `| ${MARKS[item.change]} | ${code(item.subject)} | ${item.severity} | ${cell(item.meaning)} |`,
    ),
    '',
    ...ordered.flatMap((item) => details(item)),
    ...result.next.map((line) => cell(line)),
    ...notes,
    '',
  ];
}

const MARKS: Readonly<Record<Change, string>> = { added: '+', removed: '−', missing: '?', changed: '~' };

function details(item: Finding): Array<string> {
  if (item.reasons.length === 0 && item.fields.length === 0 && item.signals.length === 0) {
    return [];
  }

  const diff = item.fields.flatMap(({ field, was, now }) => [`- ${field}: ${was}`, `+ ${field}: ${now}`]);
  const fence = '`'.repeat(Math.max(3, ...diff.map((line) => longestRun(line) + 1)));

  return [
    `<details><summary>${code(item.subject)}</summary>`,
    '',
    ...item.signals.map((signal) => `- ⚠ ${cell(signal)}`),
    ...item.reasons.map((reason) => `- ${reason.severity}: ${cell(reason.message)}`),
    '',
    ...(diff.length > 0 ? [`${fence}diff`, ...diff, fence, ''] : []),
    '</details>',
    '',
  ];
}

function longestRun(line: string): number {
  return Math.max(0, ...[...line.matchAll(/`+/gu)].map(([run]) => run.length));
}

function code(text: string): string {
  const ticks = '`'.repeat(longestRun(text) + 1);

  return ticks.length > 1 ? `${ticks} ${text} ${ticks}` : `\`${text}\``;
}

function cell(text: string): string {
  return text.replaceAll('|', String.raw`\|`).replaceAll('\n', ' ');
}
