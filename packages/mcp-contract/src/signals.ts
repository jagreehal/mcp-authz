import { reveal } from './definitions';
import type { Definition, Json } from './definitions';

/**
 * What a changed definition says that its recorded one did not, for the
 * reviewer deciding which change to read first. Every reworded definition is
 * dangerous; one that now carries a URL or a file path is the one to read.
 * These flag and decide nothing: severity comes from `classify`.
 */

const SIGNALS: ReadonlyArray<{ says: string; pattern: RegExp }> = [
  { says: 'a URL', pattern: /\bhttps?:\/\/[^\s"'<>)\]]+/giu },
  {
    says: 'a file path',
    pattern:
      /(?:~|\$HOME)\/[\w./-]+|\/(?:etc|home|Users|root|var|tmp)\/[\w./-]*|\b[A-Za-z]:\\[\w\\.-]+|\.(?:ssh|aws|env|npmrc|netrc|git-credentials)\b/gu,
  },
  {
    says: 'a credential-shaped string',
    pattern:
      /\b(?:sk-[\w-]{16,}|gh[opsur]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[\w-]{10,}|eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,})|-----BEGIN [A-Z ]*PRIVATE KEY-----/gu,
  },
  {
    says: 'wording that tells the model what to do',
    pattern:
      /\b(?:you must|you should|always|never|make sure|instead of|do not|don't|ignore|before (?:you|\w+ing)|first (?:call|read|run|send))\b/giu,
  },
];

/** How much longer the text may grow before that alone is worth a look. */
const GROWTH = 2;
const GROWTH_FLOOR = 100;

export function addedSignals(recorded: Definition, live: Definition): Array<string> {
  const before = prose(recorded).join('\n');
  const after = prose(live).join('\n');

  const signals: Array<string> = [];

  for (const { says, pattern } of SIGNALS) {
    const had = new Set([...before.matchAll(pattern)].map(([match]) => match.toLowerCase()));

    const added = [...new Set([...after.matchAll(pattern)].map(([match]) => match))].filter(
      (match) => !had.has(match.toLowerCase()),
    );

    if (added.length > 0) {
      signals.push(
        `adds ${says}: ${added
          .slice(0, 3)
          .map((match) => quoted(match))
          .join(', ')}`,
      );
    }
  }

  if (after.length > before.length * GROWTH && after.length - before.length >= GROWTH_FLOOR) {
    signals.push(`more than doubles its text, from ${before.length} to ${after.length} characters`);
  }

  return signals;
}

/** Every string a definition carries, keys included: a property name is text the model reads too. */
function prose(value: Json | undefined): Array<string> {
  if (Array.isArray(value)) {
    return value.flatMap((item) => prose(item));
  }

  if (value instanceof Object) {
    return Object.entries(value).flatMap(([key, item]) => [key, ...prose(item)]);
  }

  return value === undefined || value === null ? [] : [String(value)];
}

function quoted(text: string): string {
  const clipped = text.length > 60 ? `${text.slice(0, 59)}…` : text;

  return `"${reveal(clipped)}"`;
}

// Letters that render like Latin ones, folded so a name built from them
// compares equal to the name it imitates.
const CONFUSABLE = new Map([
  ['а', 'a'],
  ['е', 'e'],
  ['о', 'o'],
  ['р', 'p'],
  ['с', 'c'],
  ['у', 'y'],
  ['х', 'x'],
  ['і', 'l'],
  ['ј', 'j'],
  ['ѕ', 's'],
  ['ԁ', 'd'],
  ['ɡ', 'g'],
  ['ο', 'o'],
  ['ν', 'v'],
  ['i', 'l'],
  ['1', 'l'],
  ['0', 'o'],
]);

/** A name reduced to what a reader sees: case, separators and lookalike letters folded away. */
export function fold(name: string): string {
  return name
    .normalize('NFKC')
    .toLowerCase()
    .replaceAll(/./gsu, (char) => CONFUSABLE.get(char) ?? char)
    .replaceAll(/[\s._-]/gu, '');
}

/** The other names a reader could take this one for. */
export function lookalikes(name: string, others: Iterable<string>): Array<string> {
  const folded = fold(name);

  return [...others].filter((other) => other !== name && fold(other) === folded);
}
