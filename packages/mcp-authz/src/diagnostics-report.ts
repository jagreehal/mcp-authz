import type { Diagnostic } from './compile';

const HEADINGS = { error: 'Errors', warning: 'Warnings', note: 'Notes' } as const;

export function printDiagnostics(diagnostics: ReadonlyArray<Diagnostic>): void {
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
