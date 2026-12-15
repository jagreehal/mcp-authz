import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { canonicalJson, digestOf } from './canonical-json';
import type { CanonicalInput } from './canonical-json';

const VECTORS = z
  .object({ cases: z.array(z.object({ name: z.string(), input: z.string(), output: z.string() })) })
  .parse(
    JSON.parse(
      readFileSync(new URL('../../../conformance/v2/canonicalisation/rfc8785.json', import.meta.url), 'utf8'),
    ),
  );

const JSON_VALUE = z.custom<CanonicalInput>(() => true);

describe('canonicalJson', () => {
  it.each(VECTORS.cases)('$name', ({ input, output }) => {
    expect(canonicalJson(JSON_VALUE.parse(JSON.parse(input)))).toBe(output);
  });

  it('orders integer-like keys as strings, which JSON.stringify does not', () => {
    expect(canonicalJson({ 2: 'b', 10: 'a' })).toBe('{"10":"a","2":"b"}');
  });

  it('leaves out an undefined member, as JSON does', () => {
    expect(canonicalJson({ a: undefined, b: 1 })).toBe('{"b":1}');
  });

  it('refuses a number JSON cannot hold', () => {
    expect(() => canonicalJson(Number.NaN)).toThrow('JCS has no form for NaN');
    expect(() => canonicalJson({ big: Number.POSITIVE_INFINITY })).toThrow('only finite numbers are JSON');
  });

  it('refuses a lone surrogate, in a value or a key', () => {
    expect(() => canonicalJson('\uD800')).toThrow('lone surrogate');
    expect(() => canonicalJson({ '\uDC00': 1 })).toThrow('lone surrogate');
  });
});

describe('digestOf', () => {
  it('names the same value the same way whatever order its keys were written in', async () => {
    const one = await digestOf({ a: 1, b: [true, null] });

    expect(one).toMatch(/^sha256:[0-9a-f]{64}$/u);
    expect(await digestOf({ b: [true, null], a: 1 })).toBe(one);
    expect(await digestOf({ a: 2, b: [true, null] })).not.toBe(one);
  });
});
