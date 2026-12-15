import { MATCH_FIELDS } from './atoms';
import type { Match } from './atoms';
import type { ParsedBoundary, ParsedRule } from './evaluate';
import { entriesOf } from './prices';
import type { CapabilityEntry, ServerPrices } from './prices';

/** One server's prices. `skills` is present only when it prices one, so a policy without them keeps its digest. */
type ServerDocument = Record<'tools' | 'prompts' | 'resources', Record<string, CapabilityEntry>> & {
  skills?: Record<string, string | false>;
};

/** The document as validated and normalised: what a digest names and a diff compares. */
export type PolicyDocument = {
  version: 1;
  permissions?: Array<string>;
  roles: Record<string, Array<string>>;
  rules: Array<{ id: string; match: Match; role: Array<string>; deny: boolean }>;
  servers: Record<string, ServerDocument>;
  /** Present only when the policy has boundaries, so a policy without them keeps its digest. */
  boundaries?: Array<{ id: string; match: Match; allow: Array<string> }>;
};

export function documentOf({
  catalogue,
  roles,
  rules,
  servers,
  boundaries,
}: {
  catalogue: ReadonlyArray<string> | undefined;
  roles: ReadonlyMap<string, ReadonlyArray<string>>;
  rules: ReadonlyArray<ParsedRule>;
  servers: ReadonlyMap<string, ServerPrices<string>>;
  boundaries: ReadonlyArray<ParsedBoundary>;
}): PolicyDocument {
  const document: PolicyDocument = {
    version: 1,
    roles: Object.fromEntries([...roles].map(([role, permissions]) => [role, [...permissions]])),
    rules: rules.map((rule) => ({
      id: rule.id,
      match: copyMatch(rule.match),
      role: [...rule.roles],
      deny: rule.deny,
    })),
    servers: Object.fromEntries([...servers].map(([server, kinds]) => [server, serverDocument(kinds)])),
  };

  if (catalogue !== undefined) {
    document.permissions = [...catalogue];
  }

  if (boundaries.length > 0) {
    document.boundaries = boundaries.map((boundary) => ({
      id: boundary.id,
      match: copyMatch(boundary.match),
      allow: [...boundary.allow],
    }));
  }

  return document;
}

function serverDocument(kinds: ServerPrices<string>): ServerDocument {
  const document: ServerDocument = {
    tools: entriesOf(kinds.get('tool')),
    prompts: entriesOf(kinds.get('prompt')),
    resources: entriesOf(kinds.get('resource')),
  };

  const skills = [...(kinds.get('skill') ?? [])];

  if (skills.length > 0) {
    document.skills = Object.fromEntries(
      skills.map(([name, price]) => [name, price === 'off' ? false : price.permission]),
    );
  }

  return document;
}

function copyMatch(match: Match): Match {
  const copy: Match = {};

  for (const field of MATCH_FIELDS) {
    const value = match[field];

    if (value !== undefined) {
      copy[field] = value;
    }
  }

  if (match.claim !== undefined) {
    copy.claim = { ...match.claim };
  }

  return copy;
}

/** Frozen all the way down, so nothing holding the document can change what a digest names. */
export function deepFreeze<T>(value: T): T {
  if (isObject(value) && !Object.isFrozen(value)) {
    Object.freeze(value);

    for (const inner of Object.values(value)) {
      deepFreeze(inner);
    }
  }

  return value;
}

function isObject<T>(value: T): value is T & object {
  return value !== null && typeof value === 'object';
}
