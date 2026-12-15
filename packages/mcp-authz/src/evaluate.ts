import { atomKey, atomsOf } from './atoms';
import type { Atom, Match } from './atoms';

/**
 * Which matching rules produced a decision. Bumped whenever the evaluator could
 * decide differently for the same document, and hashed into every compiled
 * bundle, so a bundle id always names one set of decisions.
 */
export const EVALUATOR = 'mcp-authz-evaluator/2';

/** A rule as validated: its place in the document, the facts it asks and what it grants. */
export type ParsedRule = { index: number; id: string; match: Match; deny: boolean; roles: Array<string> };

/** A boundary as validated. */
export type ParsedBoundary = { index: number; id: string; match: Match; allow: Array<string> };

/** A compiled rule: the indices of the facts it needs, and what it does when they all hold. */
export type CompiledRule = {
  id: string;
  index: number;
  atoms: ReadonlyArray<number>;
  deny: boolean;
  roles: ReadonlyArray<string>;
};

/** A compiled boundary: the facts it needs, and the ceiling it sets when they all hold. */
export type CompiledBoundary = {
  id: string;
  index: number;
  atoms: ReadonlyArray<number>;
  allow: ReadonlyArray<string>;
};

/** The outcome of the rules for one combination of facts. */
export type Evaluated = {
  matched: ReadonlyArray<CompiledRule>;
  deniedBy?: CompiledRule;
  roles: Array<string>;
  /** What the roles grant, before any boundary. */
  granted: Array<string>;
  /** Every boundary that matched. */
  boundedBy: ReadonlyArray<CompiledBoundary>;
  /** What the principal holds: the grant, within every matching boundary. */
  permissions: Array<string>;
};

/** The policy as facts and rules, for analysis. Runtime decisions go through the same `evaluate`. */
export type PolicyAnalysis = {
  /** Every distinct fact any rule asks about, in first-use order. */
  readonly atoms: ReadonlyArray<Atom>;
  readonly rules: ReadonlyArray<CompiledRule>;
  readonly boundaries: ReadonlyArray<CompiledBoundary>;
  /** Roles and permissions for one answer per atom, `truth[i]` answering `atoms[i]`. */
  readonly evaluate: (truth: ReadonlyArray<boolean>) => Evaluated;
};

/** Number each distinct fact once, and say for each rule and boundary which facts it needs. */
export function compileRules(
  rules: ReadonlyArray<ParsedRule>,
  roles: ReadonlyMap<string, ReadonlyArray<string>>,
  boundaries: ReadonlyArray<ParsedBoundary>,
): PolicyAnalysis {
  const atoms: Array<Atom> = [];
  const indexOf = new Map<string, number>();

  const numbered = (match: Match): Array<number> =>
    atomsOf(match).map((atom) => {
      const key = atomKey(atom);
      const known = indexOf.get(key);

      if (known !== undefined) {
        return known;
      }

      indexOf.set(key, atoms.length);
      atoms.push(atom);

      return atoms.length - 1;
    });

  const compiled = rules.map((rule): CompiledRule => ({
    id: rule.id,
    index: rule.index,
    atoms: numbered(rule.match),
    deny: rule.deny,
    roles: rule.roles,
  }));

  const ceilings = boundaries.map((boundary): CompiledBoundary => ({
    id: boundary.id,
    index: boundary.index,
    atoms: numbered(boundary.match),
    allow: boundary.allow,
  }));

  const evaluate = (truth: ReadonlyArray<boolean>): Evaluated => {
    const holdsAll = (needed: ReadonlyArray<number>): boolean => needed.every((atom) => truth[atom] === true);
    const matched = compiled.filter((rule) => holdsAll(rule.atoms));
    const deniedBy = matched.find((rule) => rule.deny);
    const held = deniedBy ? [] : [...new Set(matched.flatMap((rule) => rule.roles))];
    const granted = deniedBy ? [] : [...new Set(held.flatMap((role) => [...(roles.get(role) ?? [])]))];
    const boundedBy = ceilings.filter((boundary) => holdsAll(boundary.atoms));

    const evaluated: Evaluated = {
      matched,
      roles: held,
      granted,
      boundedBy,
      permissions: within(granted, boundedBy),
    };

    if (deniedBy) {
      evaluated.deniedBy = deniedBy;
    }

    return evaluated;
  };

  return { atoms, rules: compiled, boundaries: ceilings, evaluate };
}

/** The grant, within every boundary: `*` becomes what the boundaries allow. */
function within(granted: ReadonlyArray<string>, boundaries: ReadonlyArray<CompiledBoundary>): Array<string> {
  const [first] = boundaries;

  if (first === undefined) {
    return [...granted];
  }

  const candidates = granted.includes('*') ? first.allow : granted;

  return candidates.filter((permission) =>
    boundaries.every((boundary) => boundary.allow.includes(permission)),
  );
}
