import type { Provenance } from './compile';
import type { DeploymentChange } from './config';
import type { AccessChange, AccessDiff } from './diff';

/**
 * `mcp-authz diff` as a person or a CI system reads it. Pure: the CLI prints
 * what this returns, and an action can post the Markdown as a PR comment.
 */

export type DiffFormat = 'text' | 'json' | 'markdown' | 'sarif';

export type DiffReport = {
  diff: AccessDiff;
  before: Provenance;
  after: Provenance;
  /** The policy file, as SARIF locates its results. */
  policyPath: string;
  /** `--no-new-access`: an expansion, or an analysis that could not finish, is an error rather than a warning. */
  noNewAccess: boolean;
  /** What changed in the deployment config, when two were compared. */
  deployment?: ReadonlyArray<DeploymentChange>;
};

/** One deployment change in words. A changed credential reference is flagged, never interpreted. */
function describeDeploymentChange(change: DeploymentChange): string {
  const moved = `${change.path}: ${change.before ?? '(unset)'} -> ${change.after ?? '(unset)'}`;

  const notes = [
    change.trustBoundary ? 'trust boundary' : '',
    change.needsReview ? 'needs review' : '',
  ].filter(Boolean);

  return notes.length > 0 ? `${moved}  [${notes.join(', ')}]` : moved;
}

/** What a policy diff cannot see, said every time so nobody reads a pass as more than it is. */
export const DIFF_LIMITS =
  'Policy decisions only: this cannot see an upstream behaving differently, an identity provider issuing different claims, or a credential gaining rights.';

const STATUS: Readonly<Record<AccessDiff['status'], string>> = {
  unchanged: 'nobody gains or loses access',
  restricted: 'access only narrows',
  expanded: 'access widens',
  indeterminate: 'too many identity classes to check, so treated as widening',
};

/** Someone a change applies to, in words. */
export function describeWitness(change: AccessChange): string {
  const { witness } = change;
  const who = witness.email ?? `sub ${witness.sub}`;
  const claims = Object.entries(witness.claims).map(([path, value]) => `${path}=${JSON.stringify(value)}`);

  return [who, `from ${witness.issuer}`, ...claims].join(', ');
}

/** Who gains and who loses, whatever the status. */
type Changes = { added: Array<AccessChange>; removed: Array<AccessChange> };

function gainsAndLosses(diff: AccessDiff): Changes {
  switch (diff.status) {
    case 'expanded': {
      return { added: diff.added, removed: diff.removed };
    }

    case 'restricted': {
      return { added: [], removed: diff.removed };
    }

    default: {
      return { added: [], removed: [] };
    }
  }
}

function move(change: AccessChange): string {
  return `${change.before.effect} -> ${change.after.effect}`;
}

function section(title: string, changes: ReadonlyArray<AccessChange>): Array<string> {
  return changes.length === 0
    ? []
    : [
        '',
        title,
        ...changes.map(
          (change) =>
            `  ${change.server}/${change.label}  ${move(change)}  e.g. ${describeWitness(change)}  [${change.classes}]`,
        ),
      ];
}

function textOf(report: DiffReport): string {
  const { diff, before, after } = report;
  const { added, removed } = gainsAndLosses(diff);

  const lines = [
    `  ${diff.status}  ${STATUS[diff.status]} (${diff.classes} identity classes)`,
    `  bundle  ${before.bundleDigest} -> ${after.bundleDigest}`,
  ];

  const deployment = (report.deployment ?? []).map((change) => `  ${describeDeploymentChange(change)}`);

  return [
    ...lines,
    ...section('Gains', added),
    ...section('Losses', removed),
    ...(deployment.length > 0 ? ['', 'Deployment', ...deployment] : []),
    '',
    DIFF_LIMITS,
    '',
  ].join('\n');
}

function markdownOf(report: DiffReport): string {
  const { diff, before, after } = report;
  const { added, removed } = gainsAndLosses(diff);

  const rows = [
    ...added.map((change) => ['gain', change] as const),
    ...removed.map((change) => ['loss', change] as const),
  ];

  const table =
    rows.length === 0
      ? []
      : [
          '| | Capability | Before | After | For example | Classes |',
          '| - | - | - | - | - | - |',
          ...rows.map(
            ([kind, change]) =>
              `| ${kind} | \`${change.server}/${change.label}\` | ${change.before.effect} | ${change.after.effect} | ${describeWitness(change).replaceAll('|', String.raw`\|`)} | ${change.classes} |`,
          ),
          '',
        ];

  return [
    `### mcp-authz: ${STATUS[diff.status]}`,
    '',
    `\`${before.bundleDigest}\` → \`${after.bundleDigest}\`, ${diff.classes} identity classes checked.`,
    '',
    ...table,
    ...(report.deployment === undefined || report.deployment.length === 0
      ? []
      : [
          '**Deployment**',
          '',
          ...report.deployment.map((change) => `- ${describeDeploymentChange(change)}`),
          '',
        ]),
    `> ${DIFF_LIMITS}`,
    '',
  ].join('\n');
}

function sarifOf(report: DiffReport): string {
  const { diff, policyPath, noNewAccess } = report;
  const level = noNewAccess ? 'error' : 'warning';
  const location = [{ physicalLocation: { artifactLocation: { uri: policyPath } } }];
  const { added } = gainsAndLosses(diff);

  const results = [
    ...added.map((change) => ({
      ruleId: 'new-access',
      level,
      message: {
        text: `${change.server}/${change.label}: ${move(change)}, e.g. for ${describeWitness(change)}.`,
      },
      locations: location,
    })),
    ...(report.deployment ?? [])
      .filter((change) => change.trustBoundary)
      .map((change) => ({
        ruleId: 'trust-boundary',
        level: 'warning',
        message: { text: describeDeploymentChange(change) },
        locations: location,
      })),
    ...(diff.status === 'indeterminate'
      ? [
          {
            ruleId: 'analysis-incomplete',
            level,
            message: { text: STATUS.indeterminate },
            locations: location,
          },
        ]
      : []),
  ];

  return `${JSON.stringify(
    {
      version: '2.1.0',
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      runs: [
        {
          tool: {
            driver: {
              name: 'mcp-authz',
              informationUri: 'https://jagreehal.github.io/mcp-authz/',
              rules: [
                {
                  id: 'new-access',
                  shortDescription: { text: 'A policy change gives someone access they did not have' },
                },
                {
                  id: 'trust-boundary',
                  shortDescription: {
                    text: 'A deployment change moves who signs in, where calls go, or with what',
                  },
                },
                {
                  id: 'analysis-incomplete',
                  shortDescription: { text: 'The access analysis could not finish' },
                },
              ],
            },
          },
          results,
        },
      ],
    },
    null,
    2,
  )}\n`;
}

export function formatDiff(report: DiffReport, format: DiffFormat): string {
  switch (format) {
    case 'json': {
      return `${JSON.stringify({ ...report.diff, before: report.before, after: report.after, deployment: report.deployment, limits: DIFF_LIMITS }, null, 2)}\n`;
    }

    case 'markdown': {
      return markdownOf(report);
    }

    case 'sarif': {
      return sarifOf(report);
    }

    case 'text': {
      return textOf(report);
    }
  }
}
