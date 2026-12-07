import { z } from 'zod';

/**
 * JSON that every parser reads the same way.
 *
 * A message is authorized as one parser reads it and acted on as another reads
 * it. Parsers resolve a repeated key differently (JavaScript keeps the last,
 * others the first), so a body naming two tools can be priced as one and run
 * as the other. Refusing the ambiguity is the only safe reading.
 */

/**
 * Whether any object repeats a key, compared after unescaping, so `"name"` and
 * `"na\u006de"` are the same key. Only called on text JSON.parse accepted,
 * which is what lets it skip validating anything else.
 */
export function hasDuplicateKey(text: string): boolean {
  const scopes: Array<Set<string> | undefined> = [];

  for (let i = 0; i < text.length; i++) {
    const char = text[i];

    if (char === '{') {
      scopes.push(new Set());
    } else if (char === '[') {
      scopes.push(undefined);
    } else if (char === '}' || char === ']') {
      scopes.pop();
    } else if (char === '"') {
      const end = closingQuote(text, i);

      if (repeatsKey(scopes.at(-1), text, { start: i, end })) {
        return true;
      }

      i = end;
    }
  }

  return false;
}

/** Where the string opening at `start` closes. */
function closingQuote(text: string, start: number): number {
  let end = start + 1;

  while (text[end] !== '"') {
    end += text[end] === '\\' ? 2 : 1;
  }

  return end;
}

/**
 * Whether the string at `span` is a key its object has already used; adds it
 * when it is a new one. In an object, a string followed by a colon is a key.
 */
function repeatsKey(
  scope: Set<string> | undefined,
  text: string,
  span: { start: number; end: number },
): boolean {
  let next = span.end + 1;

  while (text[next] === ' ' || text[next] === '\t' || text[next] === '\r' || text[next] === '\n') {
    next++;
  }

  if (scope === undefined || text[next] !== ':') {
    return false;
  }

  const key = String(JSON.parse(text.slice(span.start, span.end + 1)));

  if (scope.has(key)) {
    return true;
  }

  scope.add(key);

  return false;
}

/**
 * JSON numbers, read without rounding.
 *
 * `JSON.parse` turns every number into the nearest double. A value checked
 * that way can differ from the one a server reading it exactly (a Python int,
 * a Decimal, a Go big number) acts on: `9007199254740993`, `9007199254740993e0`
 * and `1.0000000000000001` all check as their rounded neighbour. And an answer
 * re-serialized from a double arrives changed. Both are fixed with
 * `JSON.rawJSON`, which `JSON.stringify` writes out as the text it was given.
 * Node 24 and current Workers have it.
 */
declare global {
  // ES2024 has these, and the project's lib stops at ES2023.
  interface JSON {
    rawJSON(text: string): RawNumber;
    isRawJSON(value: unknown): value is RawNumber;
  }
}

/** A number held as the text it arrived as, which `JSON.stringify` writes back out. */
export type RawNumber = { readonly rawJSON: string };

/** What `parseChecked` and `parseVerbatim` return: JSON, some numbers held as text. */
export type ParsedJson =
  string | number | boolean | null | RawNumber | Array<ParsedJson> | { [key: string]: ParsedJson };

/**
 * Whether a value is JSON as `parseChecked` or `parseVerbatim` leaves it. A check,
 * not a parse, so the value is used as it is: a copy could drop a key such as
 * `__proto__` that the bytes forwarded still carry.
 */
function isParsedJson(value: unknown): value is ParsedJson {
  if (SCALAR.safeParse(value).success || JSON.isRawJSON(value)) {
    return true;
  }

  if (Array.isArray(value)) {
    return value.every((inner) => isParsedJson(inner));
  }

  // Checked, not parsed: a parsed copy could drop a key such as `__proto__`.
  return (
    RECORD.safeParse(value).success &&
    value instanceof Object &&
    Object.values(value).every((inner) => isParsedJson(inner))
  );
}

const SCALAR = z.union([z.string(), z.number(), z.boolean(), z.null()]);
const RECORD = z.record(z.string(), z.unknown());

/** Reads a field of a parsed message as JSON, keeping the value it was given. */
export const PARSED_JSON = z.custom<ParsedJson>((value) => isParsedJson(value));

/** A parsed JSON object, kept as it is: a z.record copy would drop a key named `__proto__` and screen less than is forwarded. */
export const PARSED_OBJECT = z.custom<{ [key: string]: ParsedJson }>(
  (value) => RECORD.safeParse(value).success && isParsedJson(value),
);

type Context = { source?: string };

/**
 * For checking: a number whose text means exactly the double it parses to
 * stays a number, so `1.0`, `0.1` and `1e3` check as written. Any other comes
 * back as a raw value, which `holdsInexactNumber` finds and a check refuses,
 * rather than approve the rounded neighbour of what the server will run.
 */
export function parseChecked(text: string): ParsedJson {
  return PARSED_JSON.parse(
    JSON.parse(
      text,
      holdingNumbers((source, value) => !sameDecimal(source, String(value))),
    ),
  );
}

/** For rewriting: every number keeps the text it arrived as, digit for digit. */
export function parseVerbatim(text: string): ParsedJson {
  return PARSED_JSON.parse(
    JSON.parse(
      text,
      holdingNumbers(() => true),
    ),
  );
}

/** A JSON.parse reviver that holds each number `keepText` picks as its source text. */
function holdingNumbers(keepText: (source: string, value: number) => boolean) {
  return (_key: string, value: ParsedJson, context?: Context): ParsedJson => {
    // Every number JSON.parse reads is finite, and Number.isFinite is true only for numbers.
    if (!Number.isFinite(value) || context?.source === undefined) {
      return value;
    }

    return keepText(context.source, Number(value)) ? JSON.rawJSON(context.source) : value;
  };
}

/** Whether a value parsed by `parseChecked` holds a number that cannot be checked exactly. */
export function holdsInexactNumber(value: ParsedJson | undefined): boolean {
  if (JSON.isRawJSON(value)) {
    return true;
  }

  if (Array.isArray(value)) {
    return value.some((inner) => holdsInexactNumber(inner));
  }

  return value instanceof Object && Object.values(value).some((inner) => holdsInexactNumber(inner));
}

/**
 * Whether two JSON number texts denote the same decimal value, compared as
 * digits and an exponent so that no double is involved: `1.0` and `1`, `1e3`
 * and `1000` are the same; `9007199254740993e0` and `9007199254740992` are not.
 */
function sameDecimal(a: string, b: string): boolean {
  const x = decimal(a);
  const y = decimal(b);

  return (
    x !== undefined &&
    y !== undefined &&
    x.sign === y.sign &&
    x.digits === y.digits &&
    x.exponent === y.exponent
  );
}

function decimal(text: string): { sign: string; digits: string; exponent: number } | undefined {
  const match = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/.exec(text);

  if (!match) {
    return undefined;
  }

  const [, sign = '', whole = '', fraction = '', power = '0'] = match;
  let digits = (whole + fraction).replace(/^0+/, '');
  let exponent = Number(power) - fraction.length;

  if (digits === '') {
    return { sign: '', digits: '0', exponent: 0 };
  }

  const trailing = /0+$/.exec(digits)?.[0].length ?? 0;
  digits = digits.slice(0, digits.length - trailing);
  exponent += trailing;

  return { sign, digits, exponent };
}
