/**
 * Removes each control in turn and checks a story notices.
 *
 * For every mutation in ./controls.ts: apply it, run the control's
 * stories, restore the file. A mutation the stories survive is a guarantee
 * nothing checks, and fails this script.
 *
 * `pnpm test:controls`, or `pnpm test:controls AUTHZ-004` for the controls whose id or threat matches.
 */
import { spawnSync } from 'node:child_process';
import { globSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { CONTROLS } from './controls';
import type { Control, Mutation } from './controls';

const PACKAGE = join(import.meta.dirname, '../..');
const SRC = join(PACKAGE, 'src');
const REPORT = join(mkdtempSync(join(tmpdir(), 'controls-')), 'report.json');
const filter = process.argv[2]?.toLowerCase();
const testFiles = globSync('**/*.test.ts', { cwd: SRC }).map((file) => join(SRC, file));

function say(line: string): void {
  process.stdout.write(`${line}\n`);
}

type Report = { numPassedTests: number; numFailedTests: number; numFailedTestSuites: number };

function fileOf(title: string): string {
  const found = testFiles.filter((file) => readFileSync(file, 'utf8').includes(`'${title}'`));

  if (found.length !== 1) {
    throw new Error(`story "${title}" is in ${found.length} test files, expected 1`);
  }

  return found[0] ?? '';
}

function escape(text: string): string {
  return text.replaceAll(/[$()*+.?[\\\]^{|}]/g, String.raw`\$&`);
}

/** Runs the control's stories; true when every one passed. */
function storiesPass(control: Control): boolean {
  const files = [...new Set(control.stories.map((title) => fileOf(title)))];
  const pattern = control.stories.map((title) => escape(title)).join('|');

  rmSync(REPORT, { force: true });
  spawnSync(
    'node_modules/.bin/vitest',
    ['run', ...files, '-t', pattern, '--reporter=json', `--outputFile=${REPORT}`],
    { cwd: PACKAGE, stdio: 'ignore' },
  );

  const report: Report = JSON.parse(readFileSync(REPORT, 'utf8'));

  // A mutation that breaks the file fails the suite, not a test: that proves nothing.
  if (report.numFailedTestSuites > 0 && report.numFailedTests === 0) {
    throw new Error('the suite failed to load: the mutation broke the file rather than removing a control');
  }

  if (report.numPassedTests + report.numFailedTests === 0) {
    throw new Error(`no test matched ${pattern}`);
  }

  return report.numFailedTests === 0;
}

/** Ctrl-C mid-run must not leave a control removed from the source. */
let restoreCurrent: (() => void) | undefined;

process.on('SIGINT', () => {
  restoreCurrent?.();
  process.exit(130);
});

function withMutation(mutation: Mutation, run: () => boolean): boolean {
  const path = join(SRC, mutation.file);
  const original = readFileSync(path, 'utf8');
  const count = original.split(mutation.find).length - 1;

  if (count !== 1) {
    throw new Error(
      `${mutation.file}: expected the text once, found it ${count} times. Update src/__tests__/controls.ts.`,
    );
  }

  restoreCurrent = () => writeFileSync(path, original);
  writeFileSync(
    path,
    original.replace(mutation.find, () => mutation.replace),
  );

  try {
    return run();
  } finally {
    restoreCurrent();
    restoreCurrent = undefined;
  }
}

function prove(control: Control): Array<string> {
  if (!storiesPass(control)) {
    return [`${control.id}: its stories fail with the control in place`];
  }

  return control.mutations.flatMap((mutation) => {
    try {
      const survived = withMutation(mutation, () => storiesPass(control));

      say(`${survived ? '✗ survived' : '✓ caught  '}  ${control.id} — ${mutation.file}`);

      return survived
        ? [`${control.id}: changing \`${mutation.find.trim()}\` (${mutation.file}) fails no story`]
        : [];
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);

      say(`! error     ${control.id} — ${message}`);

      return [`${control.id}: ${message}`];
    }
  });
}

const chosen = CONTROLS.filter(
  (control) => filter === undefined || `${control.id} ${control.threat}`.toLowerCase().includes(filter),
);

const failures = chosen.flatMap((control) => prove(control));
const mutations = chosen.reduce((total, control) => total + control.mutations.length, 0);

say(`\n${mutations - failures.length} of ${mutations} mutations caught across ${chosen.length} controls.`);

if (failures.length > 0) {
  say(`\n${failures.join('\n')}`);
  process.exitCode = 1;
}
