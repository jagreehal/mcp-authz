import type { ParsedJson } from 'mcp-contract';
import { z } from 'zod';
import { unusedString } from './unused-string';

/**
 * When a call needs a person's approval, judged on its own arguments: a refund
 * above 20, a case closed with `reason: 'fraud'`. Approval is asked when any
 * condition holds. A condition that cannot read its argument holds too: what
 * it cannot judge, a person does. That is an argument left out or sent as
 * `null`, or for `above` and `below` one that is not a number; for `equals`
 * and `in`, a value of another type is simply not equal.
 *
 * Conditions compare one top-level argument with literal values, nothing
 * more, so the analysis can try every value they distinguish and `diff` stays
 * exhaustive.
 */
export type Condition =
  | { argument: string; above: number }
  | { argument: string; below: number }
  | { argument: string; equals: string | number | boolean }
  | { argument: string; in: ReadonlyArray<string | number> };

const ARGUMENT = z.string().regex(/^[A-Za-z_][\w-]*$/u);
const LITERAL = z.union([z.string(), z.number(), z.boolean()]);

export const CONDITION = z.union([
  z.strictObject({ argument: ARGUMENT, above: z.number() }),
  z.strictObject({ argument: ARGUMENT, below: z.number() }),
  z.strictObject({ argument: ARGUMENT, equals: LITERAL }),
  z.strictObject({ argument: ARGUMENT, in: z.array(z.union([z.string(), z.number()])).min(1) }),
]);

export const CONDITIONS = z.array(CONDITION).min(1);

/** A decimal's digits and exponent, without leading or trailing zeros: `20.0`, `2e1` and `20` read alike. */
function normalized(text: string): string | undefined {
  const parts = /^(-?)(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/u.exec(text);

  if (parts === null) {
    return undefined;
  }

  const [, sign = '', whole = '', fraction = '', exponent = '0'] = parts;
  const digits = `${whole}${fraction}`.replace(/^0+/u, '');
  const significant = digits.replace(/0+$/u, '');

  if (significant === '') {
    return '0';
  }

  return `${sign}${significant}e${Number(exponent) - fraction.length + (digits.length - significant.length)}`;
}

/**
 * An argument value as a number: a JSON number, also one kept verbatim.
 * Anything else is not one, and neither is a number written more precisely
 * than a double holds (`20.000000000000001`): it would be judged as the
 * double it rounds to, which is not what the upstream may read.
 */
function numberOf(value: ParsedJson | undefined): number | undefined {
  const text = value === undefined ? '' : JSON.stringify(value);
  const parsed = Number(text);

  if (!Number.isFinite(parsed) || text === '') {
    return undefined;
  }

  return normalized(text) === normalized(String(parsed)) ? parsed : undefined;
}

/** A JSON number this cannot read exactly: a condition on it cannot be judged, so it holds. */
function imprecise(value: ParsedJson | undefined): boolean {
  return (
    value !== undefined && Number.isFinite(Number(JSON.stringify(value))) && numberOf(value) === undefined
  );
}

function same(value: ParsedJson, expected: string | number | boolean): boolean {
  return z.number().safeParse(expected).success ? numberOf(value) === expected : value === expected;
}

/** A call's arguments, as the proxy read them. */
export type Arguments = Readonly<Record<string, ParsedJson>>;

/** The argument a caller sent under this name. `toString` on `{}` is the object's own method, not one. */
function sent(args: Arguments | undefined, name: string): ParsedJson | undefined {
  return args !== undefined && Object.hasOwn(args, name) ? args[name] : undefined;
}

/** Whether this one condition asks for approval of a call with these arguments. */
export function conditionHolds(condition: Condition, args: Arguments | undefined): boolean {
  const value = sent(args, condition.argument);

  if (imprecise(value)) {
    return true;
  }

  if ('above' in condition || 'below' in condition) {
    const number = numberOf(value);

    if (number === undefined) {
      return true;
    }

    return 'above' in condition ? number > condition.above : number < condition.below;
  }

  // An upstream reads `null` as it reads nothing: its default, which no literal here can vouch for.
  if (value === undefined || value === null) {
    return true;
  }

  return 'equals' in condition
    ? same(value, condition.equals)
    : condition.in.some((expected) => same(value, expected));
}

/** Whether a call with these arguments needs approval under these conditions. */
export function approvalApplies(conditions: ReadonlyArray<Condition>, args: Arguments | undefined): boolean {
  return conditions.some((condition) => conditionHolds(condition, args));
}

/** Arguments by name: the values the conditions distinguish, plus one none of them names. */
export type ArgumentWitness = Record<string, string | number | boolean | null>;

type Value = string | number | boolean | null;

/**
 * A number past `point` in `direction`. One away, unless a double that large
 * cannot tell: `1e20 + 1` is `1e20`, and a witness that is not past the
 * threshold would hide every call that is.
 */
function beyond(point: number, direction: 1 | -1): number {
  const near = point + direction;
  const far = near === point ? point + direction * Math.abs(point) : near;

  return Math.max(-Number.MAX_VALUE, Math.min(Number.MAX_VALUE, far));
}

/** The number halfway between two, also when their sum is too large for a double. */
function midpoint(lower: number, upper: number): number {
  const sum = lower + upper;

  return Number.isFinite(sum) ? sum / 2 : lower / 2 + upper / 2;
}

/**
 * One number from each interval the points cut the line into: each point, the
 * midpoint between each neighbouring pair, and one beyond each end.
 */
function numbersAround(points: ReadonlyArray<number>): Array<number> {
  if (points.length === 0) {
    return [];
  }

  const sorted = [...new Set(points)].toSorted((a, b) => a - b);
  const between = sorted.slice(1).map((upper, index) => midpoint(sorted[index] ?? upper, upper));

  return [beyond(Math.min(...sorted), -1), ...sorted, ...between, beyond(Math.max(...sorted), 1)];
}

/** The literal values an `equals` or `in` condition names; none for a threshold. */
function namedBy(condition: Condition): ReadonlyArray<Value> {
  if ('equals' in condition) {
    return [condition.equals];
  }

  return 'in' in condition ? condition.in : [];
}

/** Where a condition's answer can change along the number line. */
function pointsOf(condition: Condition): Array<number> {
  if ('above' in condition) {
    return [condition.above];
  }

  if ('below' in condition) {
    return [condition.below];
  }

  return namedBy(condition).filter((value): value is number => typeof value === 'number');
}

/** Each value that sits on a different side of some condition, per argument. */
function valuesFor(conditions: ReadonlyArray<Condition>): Map<string, Array<Value>> {
  const values = new Map<string, Array<Value>>();

  for (const argument of new Set(conditions.map((condition) => condition.argument))) {
    const about = conditions.filter((condition) => condition.argument === argument);
    const named = about.flatMap((condition) => namedBy(condition));
    // A string no condition names: wrong-typed for a threshold, unequal for a literal.
    const other = unusedString('mcp-authz:other', named);

    values.set(argument, [
      ...new Set([
        null,
        ...numbersAround(about.flatMap((condition) => pointsOf(condition))),
        ...named,
        other,
      ]),
    ]);
  }

  return values;
}

/** How many witnesses `argumentWitnesses` would build, counted without building them. */
export function argumentWitnessCount(conditions: ReadonlyArray<Condition>): number {
  return [...valuesFor(conditions).values()].reduce((count, candidates) => count * candidates.length, 1);
}

/**
 * Every combination of argument values these conditions tell apart. Between
 * them they cover every call: two calls given the same answers by every
 * condition are treated the same. (`null` stands for the argument left out.)
 */
export function argumentWitnesses(conditions: ReadonlyArray<Condition>): Array<ArgumentWitness> {
  let witnesses: Array<ArgumentWitness> = [{}];

  for (const [argument, candidates] of valuesFor(conditions)) {
    witnesses = witnesses.flatMap((witness) =>
      candidates.map((value) => ({ ...witness, [argument]: value })),
    );
  }

  return witnesses.map((witness) =>
    Object.fromEntries(Object.entries(witness).filter(([, value]) => value !== null)),
  );
}
