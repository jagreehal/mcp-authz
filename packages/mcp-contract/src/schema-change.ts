/**
 * Which way a JSON Schema moved, keyword by keyword. For a gate, a looser
 * input is more that can reach the server, so the caller decides what wider,
 * narrower and unknown each cost. A keyword this does not model is reported as unknown,
 * never skipped, so an unmodelled change can only make a report louder.
 */
import { z } from 'zod';
import { canonical, isJson } from './definitions';

export type Json = z.infer<ReturnType<typeof z.json>>;

/**
 * Checks a value read from a definition. Everything here takes what it
 * returns: the value itself, since z.json() would copy it and drop a key named
 * `__proto__`, and a change under that key would go unclassified.
 */
export const JSON_VALUE = z.custom<Json>((value) => isJson(value));

export type JsonObject = { [key: string]: Json };

/** A keyword's value, or undefined where the schema leaves the keyword out. */
type Value = Json | undefined;

const NUMBER = z.number();
const STRING = z.string();
const LIST = z.array(z.unknown());

// Shallow: its input is already JSON, so only the outer shape is in question.
const OBJECT = z.record(z.string(), z.unknown());

/** Wider accepts values the old schema rejected; narrower rejects ones it accepted. */
export type Direction = 'wider' | 'narrower' | 'unknown' | 'words';

export type SchemaChange = {
  /** Where in the schema, as a dotted path: `""` for the root, `.a[].b` inside. */
  path: string;
  direction: Direction;
  /** One line, without the path: `type string -> number`, `is now required`. */
  message: string;
};

export function compareSchemas(before: Json, after: Json): Array<SchemaChange> {
  const out: Array<SchemaChange> = [];

  walk(before, after, new Scope(out, ''));

  return out;
}

/** Keywords the model reads as prose. Rewording one is how a schema steers it. */
const WORDS = new Set(['$comment', 'default', 'deprecated', 'description', 'examples', 'title']);

/** Only the prose that differs, for a schema present on one side alone. */
export function compareProse(before: Json | undefined, after: Json | undefined): Array<SchemaChange> {
  const out: Array<SchemaChange> = [];

  new Scope(out, '').prose(before, after);

  return out;
}

class Scope {
  constructor(
    private readonly out: Array<SchemaChange>,
    readonly path: string,
  ) {}

  walk(before: Value, after: Value, path: string): void {
    walk(before, after, new Scope(this.out, path));
  }

  report(direction: Direction, message: string, path = this.path): void {
    this.out.push({ path, direction, message });
  }

  constrained(tighter: boolean, message: string, path = this.path): void {
    this.report(tighter ? 'narrower' : 'wider', message, path);
  }

  /**
   * Prose one side has and the other lacks, wherever it sits. A schema node
   * that appears or goes whole is never walked keyword by keyword, yet its
   * prose is what the model reads, whichever way it moves validation.
   */
  prose(before: Value, after: Value, path = this.path): void {
    const gone = proseIn(before);

    for (const found of proseIn(after)) {
      const at = gone.findIndex((old) => old.text === found.text);

      if (at === -1) {
        this.report('words', `${found.keyword} added inside a new schema`, path);
      } else {
        gone.splice(at, 1);
      }
    }

    for (const { keyword } of gone) {
      this.report('words', `${keyword} removed with part of the schema`, path);
    }
  }
}

/** One keyword's value on both sides; a handler only sees one when the two differ. */
type Change = {
  before: Value;
  after: Value;
  keyword: string;
  /** The schemas the keyword sits in, for a keyword whose meaning depends on its neighbours. */
  parents: { before: JsonObject; after: JsonObject };
};

type Handler = (change: Change, cx: Scope) => void;

/** A constraint that appears narrows, one that disappears widens, and `whenBoth` decides the rest. */
function presence(whenBoth: Handler): Handler {
  return (change, cx) => {
    const { before, after, keyword } = change;

    if (before === undefined) {
      cx.constrained(true, `${keyword} added (${show(after)})`);
      cx.prose(before, after);
    } else if (after === undefined) {
      cx.constrained(false, `${keyword} removed`);
      cx.prose(before, after);
    } else {
      whenBoth(change, cx);
    }
  };
}

// Needs only the values, so a handler can pass on what it narrowed; it still fits where a Handler goes.
const incomparable = (
  { before, after, keyword }: Pick<Change, 'before' | 'after' | 'keyword'>,
  cx: Scope,
): void => {
  cx.report('unknown', `${keyword} ${show(before)} -> ${show(after)}`);
};

/** `minimum: 5` allows less than `minimum: 1`, so for a lower bound the larger value is tighter. */
function bound(side: 'lower' | 'upper'): Handler {
  return presence(({ before, after, keyword }, cx) => {
    const b = NUMBER.safeParse(before);
    const a = NUMBER.safeParse(after);

    if (!b.success || !a.success) {
      incomparable({ before, after, keyword }, cx);

      return;
    }

    cx.constrained(side === 'lower' ? a.data > b.data : a.data < b.data, `${keyword} ${b.data} -> ${a.data}`);
  });
}

/**
 * A branch added to `anyOf` widens and one added to `allOf` narrows. `oneOf`
 * is neither: a new branch overlapping an old one turns a valid value into a
 * two-match rejection.
 */
function combinator(addingWidens: boolean | 'unknown'): Handler {
  return presence(({ before, after, keyword }, cx) => {
    // A branch is compared whole, so the prose of a new one is looked for here.
    cx.prose(before, after);

    if (!Array.isArray(before) || !Array.isArray(after)) {
      cx.report('unknown', `${keyword} changed`);

      return;
    }

    const { added, removed } = diffValues(before, after);

    const report = (tighter: boolean, message: string): void => {
      if (addingWidens === 'unknown') {
        cx.report('unknown', message);
      } else {
        cx.constrained(tighter, message);
      }
    };

    if (added.length > 0) {
      report(addingWidens === false, `${keyword}: ${added.length} branch(es) added`);
    }

    if (removed.length > 0) {
      report(addingWidens === true, `${keyword}: ${removed.length} branch(es) removed`);
    }
  });
}

const definitions: Handler = ({ before, after, keyword }, cx) => {
  if (!isRecord(before) || !isRecord(after)) {
    cx.report('unknown', `${keyword} changed`);
    cx.prose(before, after);

    return;
  }

  const { common, removed, added } = diffKeys(before, after);

  // A definition can be used under `not`, which turns narrower into wider, so only prose keeps its direction.
  for (const name of common) {
    const inner: Array<SchemaChange> = [];

    walk(before[name], after[name], new Scope(inner, `${cx.path}#${name}`));

    for (const change of inner) {
      cx.report(change.direction === 'words' ? 'words' : 'unknown', change.message, change.path);
    }
  }

  for (const name of [...removed, ...added]) {
    cx.report('unknown', `definition ${removed.includes(name) ? 'removed' : 'added'}`, `${cx.path}#${name}`);
    cx.prose(before[name], after[name], `${cx.path}#${name}`);
  }
};

const KEYWORDS = {
  type({ before, after }, cx) {
    const b = typeSet(before);
    const a = typeSet(after);

    if (setEqual(b, a)) {
      return;
    }

    const message = `type ${formatTypes(b)} -> ${formatTypes(a)}`;

    // A missing `type` means any type, the widest set there is.
    if (b.size === 0 || isSubset(b, a)) {
      cx.constrained(b.size === 0, message);
    } else if (a.size === 0 || isSubset(a, b)) {
      cx.constrained(a.size !== 0, message);
    } else {
      cx.report('unknown', message);
    }
  },

  required({ before, after }, cx) {
    const { added, removed } = diffValues(stringArray(before), stringArray(after));

    for (const name of added) {
      cx.constrained(true, 'is now required', `${cx.path}.${name}`);
    }

    for (const name of removed) {
      cx.constrained(false, 'is no longer required', `${cx.path}.${name}`);
    }
  },

  properties({ before, after, parents }, cx) {
    const b = isRecord(before) ? before : {};
    const a = isRecord(after) ? after : {};
    const { added, removed, common } = diffKeys(b, a);

    for (const name of common) {
      cx.walk(b[name], a[name], `${cx.path}.${name}`);
    }

    // A removed property's values fall to whatever governs the rest of the object.
    const fallsTo = rest(parents.after);

    for (const name of removed) {
      cx.report(fallsTo, `property removed; its values are now ${FALLS_TO[fallsTo]}`, `${cx.path}.${name}`);
      cx.prose(b[name], undefined, `${cx.path}.${name}`);
    }

    // A new argument is a new way for data to leave, whatever `required` says.
    for (const name of added) {
      cx.constrained(false, 'property added', `${cx.path}.${name}`);
      cx.prose(undefined, a[name], `${cx.path}.${name}`);
    }
  },

  additionalProperties({ before, after }, cx) {
    if (isRecord(before) && isRecord(after)) {
      cx.walk(before, after, `${cx.path}[key]`);

      return;
    }

    cx.prose(before, after);

    // Absent means allowed, so only an explicit `false` closes the object.
    const closed = after === false;

    if (closed !== (before === false)) {
      cx.constrained(
        closed,
        closed ? 'no longer allows additional properties' : 'now allows additional properties',
      );

      return;
    }

    if (isRecord(after) || isRecord(before)) {
      const tighter = isRecord(after);

      cx.constrained(
        tighter,
        tighter
          ? 'additional properties are now constrained'
          : 'additional properties are no longer constrained',
      );
    }
  },

  items: presence(({ before, after }, cx) => {
    cx.walk(before, after, `${cx.path}[]`);
  }),

  prefixItems: presence(({ before, after, keyword }, cx) => {
    if (Array.isArray(before) && Array.isArray(after) && before.length === after.length) {
      for (const [i, b] of before.entries()) {
        cx.walk(b, after[i], `${cx.path}[${i}]`);
      }
    } else {
      cx.report('unknown', `${keyword} changed`);
      cx.prose(before, after);
    }
  }),

  const: presence(incomparable),

  enum: presence(({ before, after, keyword }, cx) => {
    if (!Array.isArray(before) || !Array.isArray(after)) {
      incomparable({ before, after, keyword }, cx);

      return;
    }

    const { added, removed } = diffValues(before, after);

    if (removed.length > 0) {
      cx.constrained(true, `enum no longer accepts ${formatValues(removed)}`);
    }

    if (added.length > 0) {
      cx.constrained(false, `enum now includes ${formatValues(added)}`);
    }
  }),

  anyOf: combinator(true),
  oneOf: combinator('unknown'),
  allOf: combinator(false),

  minimum: bound('lower'),
  exclusiveMinimum: bound('lower'),
  minLength: bound('lower'),
  minItems: bound('lower'),
  minProperties: bound('lower'),
  maximum: bound('upper'),
  exclusiveMaximum: bound('upper'),
  maxLength: bound('upper'),
  maxItems: bound('upper'),
  maxProperties: bound('upper'),

  // Two concrete patterns cannot be ordered without deciding regex containment.
  pattern: presence(incomparable),
  format: presence(incomparable),
  multipleOf: presence(incomparable),

  uniqueItems({ before, after }, cx) {
    // Absent and `false` both allow duplicates, so only a flip to `true` matters.
    const unique = after === true;

    if (unique !== (before === true)) {
      cx.constrained(unique, unique ? 'items must now be unique' : 'items need no longer be unique');
    }
  },

  $defs: definitions,
  definitions,
} satisfies Record<string, Handler>;

const HANDLERS = new Map<string, Handler>(Object.entries(KEYWORDS));

const FALLS_TO: Record<Direction, string> = {
  wider: 'unchecked',
  narrower: 'refused',
  unknown: 'checked by the rest of the schema',
  words: '',
};

/**
 * What happens to a property name the schema no longer lists. Closed, it is
 * refused; open, anything goes; checked by some other keyword, this cannot
 * tell which way it moved without comparing the two schemas.
 */
function rest(schema: JsonObject): Direction {
  if (schema.patternProperties !== undefined || schema.unevaluatedProperties !== undefined) {
    return 'unknown';
  }

  if (schema.additionalProperties === false) {
    return 'narrower';
  }

  return schema.additionalProperties === undefined || schema.additionalProperties === true
    ? 'wider'
    : 'unknown';
}

/** `true` (or `{}`) accepts everything and `false` nothing; any other schema sits between. */
function width(schema: Value): number {
  if (schema === true || (isRecord(schema) && Object.keys(schema).length === 0)) {
    return 2;
  }

  return schema === false ? 0 : 1;
}

function walk(before: Value, after: Value, cx: Scope): void {
  if (same(before, after)) {
    return;
  }

  // Either side compared whole is not walked, so its prose is looked for here.
  if (!isRecord(before) || !isRecord(after)) {
    cx.prose(before, after);
  }

  // A boolean schema can only be compared whole, but which way it moved is still known.
  if (isBoolean(before) || isBoolean(after)) {
    cx.constrained(width(after) < width(before), `schema ${show(before)} -> ${show(after)}`);

    return;
  }

  if (!isRecord(before) || !isRecord(after)) {
    cx.report('unknown', 'schema changed');

    return;
  }

  // Table order first so the report reads top-down; unknown keywords after.
  const keys = new Set([...Object.keys(KEYWORDS), ...Object.keys(before), ...Object.keys(after)]);

  for (const keyword of keys) {
    if (!same(before[keyword], after[keyword])) {
      compareKeyword(
        { before: before[keyword], after: after[keyword], keyword, parents: { before, after } },
        cx,
      );
    }
  }
}

/** Its handler, or, for a keyword no handler models, prose or unknown: never skipped. */
function compareKeyword(change: Change, cx: Scope): void {
  const handler = HANDLERS.get(change.keyword);

  if (handler) {
    handler(change, cx);
  } else if (WORDS.has(change.keyword)) {
    cx.report('words', `${change.keyword} reworded`);
  } else {
    cx.report('unknown', `${change.keyword} changed`);
    cx.prose(change.before, change.after);
  }
}

/** Map keywords whose keys are names, not keywords: a property called `title` is not prose. */
const NAMED = new Set(['$defs', 'definitions', 'dependentSchemas', 'patternProperties', 'properties']);

/** Every prose keyword inside a value, with its text, so the same prose moved elsewhere still matches. */
function proseIn(value: Value, named = false): Array<{ keyword: string; text: string }> {
  if (Array.isArray(value)) {
    return value.flatMap((item) => proseIn(item));
  }

  if (!isRecord(value)) {
    return [];
  }

  return Object.entries(value).flatMap(([key, inner]) => [
    ...(!named && WORDS.has(key)
      ? [{ keyword: key, text: `${key}:${JSON.stringify(canonical(inner))}` }]
      : []),
    ...proseIn(inner, !named && NAMED.has(key)),
  ]);
}

function diffKeys(before: JsonObject, after: JsonObject) {
  const b = Object.keys(before).toSorted();
  const a = Object.keys(after).toSorted();

  return {
    added: a.filter((k) => !Object.hasOwn(before, k)),
    removed: b.filter((k) => !Object.hasOwn(after, k)),
    common: a.filter((k) => Object.hasOwn(before, k)),
  };
}

function diffValues<T extends Json>(before: ReadonlyArray<T>, after: ReadonlyArray<T>) {
  return {
    added: after.filter((v) => !before.some((o) => same(v, o))),
    removed: before.filter((v) => !after.some((o) => same(v, o))),
  };
}

/** Structural equality, key order ignored, as everywhere a definition is compared. */
function same(a: Value, b: Value): boolean {
  return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
}

/** A value for a message, cut short when it is a large schema fragment. */
function show(value: Value): string {
  const text = value === undefined ? 'undefined' : JSON.stringify(value);

  return text.length > 40 ? `${text.slice(0, 37)}...` : text;
}

function typeSet(type: Value): Set<string> {
  const one = STRING.safeParse(type);

  return new Set(one.success ? [one.data] : stringArray(type));
}

function formatTypes(types: Set<string>): string {
  return types.size === 0 ? 'any' : [...types].toSorted().join('|');
}

function formatValues(values: ReadonlyArray<Json>): string {
  const shown = values.slice(0, 3).map((v) => JSON.stringify(v));

  return values.length > 3 ? `${shown.join(', ')}, ...` : shown.join(', ');
}

/** The strings in a list, or none when it is not a list. */
function stringArray(value: Value): Array<string> {
  const list = LIST.safeParse(value);

  return list.success ? list.data.flatMap((item) => STRING.safeParse(item).data ?? []) : [];
}

function setEqual(a: Set<string>, b: Set<string>): boolean {
  return a.size === b.size && isSubset(a, b);
}

function isSubset(a: Set<string>, b: Set<string>): boolean {
  return [...a].every((v) => b.has(v));
}

function isBoolean(value: Value): value is boolean {
  return value === true || value === false;
}

function isRecord(value: Value): value is JsonObject {
  return OBJECT.safeParse(value).success;
}
