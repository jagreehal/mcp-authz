import { readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

/** The skills each package ships, which agents read instead of the README. */
const PACKAGES = resolve(import.meta.dirname, '..', '..');

const SHIPPED = ['mcp-authz', 'mcp-contract'].flatMap((pkg) =>
  readdirSync(join(PACKAGES, pkg, 'skills')).map((name) => ({
    name,
    text: readFileSync(join(PACKAGES, pkg, 'skills', name, 'SKILL.md'), 'utf8'),
  })),
);

/** `mcp-authz/proxy` is `packages/mcp-authz/src/proxy.ts`; a bare package name is its index. */
function entryOf(specifier: string): string {
  const [pkg = '', sub = 'index'] = specifier.split('/');

  return join(PACKAGES, pkg, 'src', `${sub}.ts`);
}

const IMPORT = /import\s+(?:type\s+)?\{([^}]+)\}\s+from\s+'((?:mcp-authz|mcp-contract)(?:\/[a-z]+)?)'/gu;

const imported = SHIPPED.flatMap(({ name, text }) =>
  [...text.matchAll(IMPORT)].flatMap(([, names = '', specifier = '']) =>
    names
      .split(',')
      .map(
        (item) =>
          item
            .replace(/^\s*type\s+/u, '')
            .split(/\s+as\s+/u)[0]
            ?.trim() ?? '',
      )
      .filter((item) => item !== '')
      .map((item) => ({ skill: name, specifier, name: item })),
  ),
);

function exportsOf(entries: ReadonlyArray<string>): Map<string, Set<string>> {
  const program = ts.createProgram([...entries], {
    module: ts.ModuleKind.NodeNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    target: ts.ScriptTarget.ES2024,
    noEmit: true,
    skipLibCheck: true,
  });

  const checker = program.getTypeChecker();

  return new Map(
    entries.map((entry) => {
      const source = program.getSourceFile(entry);
      const symbol = source === undefined ? undefined : checker.getSymbolAtLocation(source);
      const names = symbol === undefined ? [] : checker.getExportsOfModule(symbol).map((each) => each.name);

      return [entry, new Set(names)];
    }),
  );
}

describe('the shipped skills', () => {
  it.each(SHIPPED)('$name names itself and says when to use it', ({ name, text }) => {
    const frontmatter = /^---\n([\s\S]*?)\n---\n/u.exec(text)?.[1] ?? '';

    expect(frontmatter).toMatch(new RegExp(`^name: ${name}$`, 'mu'));
    expect(frontmatter).toMatch(/^description: \S/mu);
    expect(name).toMatch(/^[a-z0-9-]{1,64}$/u);
  });

  it('import only what the packages export', { timeout: 60_000 }, () => {
    const exported = exportsOf([...new Set(imported.map(({ specifier }) => entryOf(specifier)))]);

    const missing = imported.filter(
      ({ specifier, name }) => exported.get(entryOf(specifier))?.has(name) !== true,
    );

    expect(imported.length).toBeGreaterThan(0);
    expect(missing).toEqual([]);
  });
});
