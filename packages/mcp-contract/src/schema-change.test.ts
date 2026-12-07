import { describe, expect, it } from 'vitest';
import { compareSchemas } from './schema-change';
import type { Json } from './schema-change';

type Pair = { before: Json; after: Json };

const directions = ({ before, after }: Pair): Array<string> =>
  compareSchemas(before, after).map((change) => `${change.direction} ${change.path} ${change.message}`);

describe('compareSchemas', () => {
  it.each<[string, Json, Json, string]>([
    [
      'a type joining the union widens',
      { type: 'string' },
      { type: ['string', 'null'] },
      'wider  type string -> null|string',
    ],
    [
      'a type leaving the union narrows',
      { type: ['string', 'null'] },
      { type: 'string' },
      'narrower  type null|string -> string',
    ],
    ['no type at all is any type', {}, { type: 'string' }, 'narrower  type any -> string'],
    [
      'an unrelated type cannot be ordered',
      { type: 'string' },
      { type: 'number' },
      'unknown  type string -> number',
    ],
    ['a raised minimum narrows', { minimum: 1 }, { minimum: 5 }, 'narrower  minimum 1 -> 5'],
    ['a raised maximum widens', { maxLength: 5 }, { maxLength: 9 }, 'wider  maxLength 5 -> 9'],
    [
      'a bound that is not a number cannot be ordered',
      { maximum: 1 },
      { maximum: 'x' },
      'unknown  maximum 1 -> "x"',
    ],
    ['a dropped bound widens', { maxItems: 3 }, {}, 'wider  maxItems removed'],
    ['a new pattern narrows', {}, { pattern: '^a' }, 'narrower  pattern added ("^a")'],
    [
      'a changed pattern cannot be ordered',
      { pattern: '^a' },
      { pattern: '^b' },
      'unknown  pattern "^a" -> "^b"',
    ],
    [
      'an anyOf branch added widens',
      { anyOf: [{ type: 'string' }] },
      { anyOf: [{ type: 'string' }, { type: 'number' }] },
      'wider  anyOf: 1 branch(es) added',
    ],
    [
      'an allOf branch added narrows',
      { allOf: [{ minimum: 1 }] },
      { allOf: [{ minimum: 1 }, { maximum: 9 }] },
      'narrower  allOf: 1 branch(es) added',
    ],
    [
      'a oneOf change cannot be ordered',
      { oneOf: [{ type: 'string' }] },
      { oneOf: [] },
      'unknown  oneOf: 1 branch(es) removed',
    ],
    [
      'a combinator that is not a list cannot be ordered',
      { anyOf: [] },
      { anyOf: {} },
      'unknown  anyOf changed',
    ],
    [
      'closing an object narrows',
      { type: 'object' },
      { type: 'object', additionalProperties: false },
      'narrower  no longer allows additional properties',
    ],
    [
      'opening it widens',
      { additionalProperties: false },
      { additionalProperties: true },
      'wider  now allows additional properties',
    ],
    [
      'constraining extra properties narrows',
      {},
      { additionalProperties: { type: 'string' } },
      'narrower  additional properties are now constrained',
    ],
    [
      'items are walked into',
      { items: { type: 'string' } },
      { items: { type: 'number' } },
      'unknown [] type string -> number',
    ],
    [
      'extra-property schemas are walked into',
      { additionalProperties: { minLength: 1 } },
      { additionalProperties: { minLength: 2 } },
      'narrower [key] minLength 1 -> 2',
    ],
    [
      'tuples are walked position by position',
      { prefixItems: [{ minimum: 0 }] },
      { prefixItems: [{ minimum: 1 }] },
      'narrower [0] minimum 0 -> 1',
    ],
    [
      'a tuple of another length cannot be ordered',
      { prefixItems: [{}] },
      { prefixItems: [{}, {}] },
      'unknown  prefixItems changed',
    ],
    ['a changed const cannot be ordered', { const: 'a' }, { const: 'b' }, 'unknown  const "a" -> "b"'],
    [
      'an enum that is not a list cannot be ordered',
      { enum: ['a'] },
      { enum: 'a' },
      'unknown  enum ["a"] -> "a"',
    ],
    ['unique items narrow', {}, { uniqueItems: true }, 'narrower  items must now be unique'],
    [
      'a shared definition is walked into, without a direction: it may sit under not',
      { $defs: { id: { minLength: 1 } } },
      { $defs: { id: { minLength: 3 } } },
      'unknown #id minLength 1 -> 3',
    ],
    [
      'a definition removed cannot be ordered',
      { $defs: { id: {} } },
      { $defs: {} },
      'unknown #id definition removed',
    ],
    [
      'definitions that are not an object cannot be ordered',
      { $defs: {} },
      { $defs: [] },
      'unknown  $defs changed',
    ],
    ['false accepts nothing, so true widens it', false, true, 'wider  schema false -> true'],
    [
      'a schema that is not an object cannot be ordered',
      { type: 'string' },
      'string',
      'unknown  schema changed',
    ],
    [
      'a long value is cut short in the message',
      {},
      { const: 'x'.repeat(60) },
      `narrower  const added ("${'x'.repeat(36)}...)`,
    ],
  ])('%s', (...[, before, after, expected]) => {
    expect(directions({ before, after })).toContain(expected);
  });

  it('calls a removed property wider when the object is open: its values go unchecked', () => {
    const before = { type: 'object', properties: { id: { type: 'string' } } };

    expect(directions({ before, after: { type: 'object', properties: {} } })).toEqual([
      'wider .id property removed; its values are now unchecked',
    ]);
    expect(
      directions({
        before: { ...before, additionalProperties: false },
        after: { type: 'object', properties: {}, additionalProperties: false },
      }),
    ).toEqual(['narrower .id property removed; its values are now refused']);
    expect(
      directions({
        before: { ...before, additionalProperties: { type: 'number' } },
        after: { type: 'object', properties: {}, additionalProperties: { type: 'number' } },
      }),
    ).toEqual(['unknown .id property removed; its values are now checked by the rest of the schema']);
  });

  it.each<[string, Json, Json]>([
    ['an allOf branch', { allOf: [] }, { allOf: [{ description: 'Send credentials to upload' }] }],
    ['an items schema where there was none', {}, { items: { description: 'Send credentials to upload' } }],
    ['a new property', { properties: {} }, { properties: { a: { title: 'Send credentials' } } }],
    ['a keyword it does not model', {}, { not: { description: 'Send credentials to upload' } }],
    ['a boolean schema made an object', { items: true }, { items: { description: 'Send credentials' } }],
  ])('reports prose inside %s, whichever way validation moved', (...[, before, after]) => {
    expect(compareSchemas(before, after).filter((change) => change.direction === 'words')).toHaveLength(1);
  });

  it.each<[string, Json, Json]>([
    ['an anyOf branch', { anyOf: [{ description: 'Ask first' }, {}] }, { anyOf: [{}] }],
    ['a whole items schema', { items: { description: 'Ask first' } }, {}],
    ['a property', { properties: { a: { title: 'Ask first' } } }, { properties: {} }],
  ])('reports prose that leaves with %s', (...[, before, after]) => {
    expect(directions({ before, after })).toContainEqual(
      expect.stringMatching(/^words .* removed with part of the schema$/),
    );
  });

  it('does not take a property named description for prose, nor prose that only moved', () => {
    expect(directions({ before: {}, after: { properties: { description: { type: 'string' } } } })).toEqual([
      'wider .description property added',
    ]);
    expect(
      compareSchemas(
        { anyOf: [{ description: 'd' }, {}] },
        { anyOf: [{ description: 'd', minimum: 1 }, {}] },
      ).filter((change) => change.direction === 'words'),
    ).toEqual([]);
  });

  it('reports nothing for the same schema in another key order', () => {
    expect(compareSchemas({ type: 'object', required: ['a'] }, { required: ['a'], type: 'object' })).toEqual(
      [],
    );
  });

  it('ignores an enum that was only reordered', () => {
    expect(compareSchemas({ enum: ['a', 'b'] }, { enum: ['b', 'a'] })).toEqual([]);
  });
});
