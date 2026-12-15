/**
 * RFC 8785 (JSON Canonicalization Scheme), so a digest names the same policy
 * in every language that implements the same rules.
 *
 * Sorting an object's keys and calling JSON.stringify is not this: JavaScript
 * keeps integer-like keys first and in numeric order, so a rebuilt object with
 * keys "10" and "2" still prints "2" first, where JCS wants "10". This writes
 * each member straight into the output instead of rebuilding objects.
 */

/** What JCS takes: JSON values, with `undefined` members left out as JSON leaves them out. */
export type CanonicalInput =
  | null
  | boolean
  | number
  | string
  | ReadonlyArray<CanonicalInput>
  | { readonly [key: string]: CanonicalInput | undefined };

const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

export function canonicalJson(value: CanonicalInput): string {
  if (isLiteral(value)) {
    return String(value);
  }

  if (isNumber(value)) {
    if (!Number.isFinite(value)) {
      throw new TypeError(`JCS has no form for ${value}: only finite numbers are JSON.`);
    }

    // ECMAScript's Number serialisation is the one RFC 8785 adopts, -0 included.
    return JSON.stringify(value);
  }

  if (isText(value)) {
    return canonicalString(value);
  }

  if (isList(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }

  const members = Object.keys(value)
    .filter((key) => value[key] !== undefined)
    // UTF-16 code units, which is what the default string comparison compares.
    .toSorted((a, b) => (a < b ? -1 : Number(a > b)))
    .map((key) => `${canonicalString(key)}:${canonicalJson(value[key] ?? null)}`);

  return `{${members.join(',')}}`;
}

function isLiteral(value: CanonicalInput): value is null | boolean {
  return value === null || typeof value === 'boolean';
}

function isNumber(value: CanonicalInput): value is number {
  return typeof value === 'number';
}

function isText(value: CanonicalInput): value is string {
  return typeof value === 'string';
}

function isList(value: CanonicalInput): value is ReadonlyArray<CanonicalInput> {
  return Array.isArray(value);
}

function canonicalString(text: string): string {
  if (LONE_SURROGATE.test(text)) {
    throw new TypeError('JCS refuses a string holding a lone surrogate: it is not valid Unicode.');
  }

  // JSON.stringify escapes exactly the characters RFC 8785 escapes, in the same form.
  return JSON.stringify(text);
}

/** `sha256:<hex>` of the canonical form, through Web Crypto so it runs wherever fetch does. */
export async function digestOf(value: CanonicalInput): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalJson(value));
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));

  return `sha256:${[...hash].map((byte) => byte.toString(16).padStart(2, '0')).join('')}`;
}
