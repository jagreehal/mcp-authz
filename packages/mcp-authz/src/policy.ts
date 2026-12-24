import type { Json } from 'mcp-contract';
import { z } from 'zod';
import { MATCH_FIELDS, projectIdentity } from './atoms';
import type { Match } from './atoms';
import { deepFreeze, documentOf } from './document';
import type { PolicyDocument } from './document';
import { compileRules } from './evaluate';
import type { ParsedBoundary, ParsedRule, PolicyAnalysis } from './evaluate';
import type { Identity } from './identity';
import { EMAIL } from './policy-schema';
import { parseServers } from './prices';
import type { Grantable, ServerPrices, ServerSpec } from './prices';
import { anArray, anObject, nonEmpty, rejectUnknownFields } from './shapes';

// The input to every policy, re-exported so `mcp-authz/policy` is usable
// without reaching back into the MCP half of the package.
export type { Identity } from './identity';
export type { Atom, Match } from './atoms';
export type { PolicyDocument } from './document';
export type { CompiledBoundary, CompiledRule, Evaluated, PolicyAnalysis } from './evaluate';
export type { CapabilityEntry, CapabilityKind, Price, Requirement, ServerPrices, ServerSpec } from './prices';

/**
 * Permissions are the authorization primitive. Roles are only a convenient name
 * for a set of them, which is why nothing downstream ever asks what role
 * somebody holds.
 *
 * Nothing in this file imports MCP: an identity in, a principal out. The same
 * policy gates any tool-calling surface, and MCP is one of them.
 */

export type Principal<P extends string = string> = {
  issuer: string;
  /** Stable subject from the token. Prefer it to email for anything durable. */
  sub: string;
  email?: string;
  domain?: string;
  /** The verified client (agent) acting for the caller, when the issuer is trusted to vouch for one. */
  client?: string;
  /** Who is acting for the subject, when a token exchange recorded one: the `act.sub` claim (RFC 8693). */
  actor?: string;
  roles: Array<string>;
  permissions: Array<string>;
  /** A method rather than an array check because it honours a `*` grant. */
  can: (permission: P) => boolean;
};

export type Rule<R extends string = string> = {
  /**
   * Names the rule in explanations, audit and `diff`. Defaults to its place
   * in the list, `rules[2]`, which moves when rules are reordered; give
   * one to any rule a person will ask about.
   */
  id?: string;
  /** Omit to match every authenticated caller. */
  match?: Match;
  role?: R | ReadonlyArray<R>;
  /** Matched by a deny rule and the principal gets nothing, whatever else says. */
  deny?: boolean;
};

/**
 * A ceiling: whoever it matches keeps only the permissions in `allow`, whatever
 * their roles grant. It never grants anything. Several that match all apply.
 * Keyed on `client`, it caps what one agent can do on anyone's behalf.
 */
export type Boundary<P extends string = string> = {
  /** Names the boundary in explanations and decisions. Defaults to `boundaries[i]`. */
  id?: string;
  match: Match;
  allow: ReadonlyArray<P>;
};

export type PolicySpec = {
  /** Lets a JSON policy name its schema for an editor. Ignored. */
  $schema?: string;
  /** The document format. Only 1 exists. */
  version?: number;
  /**
   * Optional source-of-truth permission catalogue. Required for a policy whose
   * roles grant only `*`; otherwise TypeScript has no literal names to infer.
   */
  permissions?: ReadonlyArray<string>;
  roles: Record<string, ReadonlyArray<string>>;
  rules: ReadonlyArray<Rule>;
  /** What each capability of each upstream server costs. Used by the proxy, `check` and `diff`. */
  servers?: Readonly<Record<string, ServerSpec>>;
  /** Ceilings on what the identities they match can do. */
  boundaries?: ReadonlyArray<Boundary>;
};

/** One rule that matched, pointed back at the line an administrator edits. */
export type MatchedRule = {
  id: string;
  /** Index into the policy's own `rules` array. */
  index: number;
  match: Match;
  roles: Array<string>;
  deny: boolean;
};

/**
 * Why a principal came out the way it did.
 *
 * The decision alone answers "may Alice do this". It cannot answer "why", and
 * that is the question asked when somebody is surprised. Deriving it a second
 * time somewhere else would be a second matcher to keep in step, so it lives
 * here beside the first one.
 */
export type Explanation<P extends string = string> = {
  principal: Principal<P>;
  /** Every matching rule, in policy order. Empty means no rule matched. */
  matched: Array<MatchedRule>;
  /** The deny that emptied the grant, when one did. */
  deniedBy?: MatchedRule;
  /** The boundaries that capped the grant, when any matched. */
  boundedBy?: Array<{ id: string; index: number; allow: Array<string> }>;
};

export type Policy<P extends string = string> = ((identity: Identity) => Principal<P>) & {
  /** Role name to the permissions it grants. Reconciled against the tools at boot. */
  readonly roles: ReadonlyMap<string, ReadonlyArray<string>>;
  /** Concrete permission vocabulary carried for builders and diagnostics. */
  readonly permissions: ReadonlyArray<P>;
  /**
   * The same decision, plus the rules that produced it. Off the request path:
   * nothing in the gate calls this, so it costs a served request nothing.
   */
  readonly explain: (identity: Identity) => Explanation<P>;
  /** Each server's capability prices, as `servers` in the document gave them. */
  readonly servers: ReadonlyMap<string, ServerPrices<P>>;
  /** The validated document, deep-frozen. */
  readonly document: Readonly<PolicyDocument>;
  readonly analysis: PolicyAnalysis;
};

export type PermissionCatalog<P extends string = string> = {
  readonly permissions: ReadonlyArray<P>;
};

/** The permissions a policy can grant, as a union of string literals. */
export type PermissionOf<T> = T extends Policy<infer P> ? P : never;

type RolesIn<T extends PolicySpec> = keyof T['roles'] & string;

type PermissionsIn<T extends PolicySpec> = T extends { readonly permissions: ReadonlyArray<string> }
  ? T['permissions'][number]
  : Exclude<T['roles'][keyof T['roles']][number], '*'>;

const TOP_LEVEL = ['$schema', 'version', 'permissions', 'roles', 'rules', 'servers', 'boundaries'];

/**
 * A policy from a plain object.
 *
 * Written inline as a literal, the permission names become a string-literal
 * union, so a tool requiring `cases:wrtie` fails to compile. Handed a parsed
 * JSON document the same call still validates its shape and still reconciles
 * against the tools at boot — it just cannot type-check names TypeScript never
 * sees. Nothing here reads the environment or the filesystem.
 *
 * There is deliberately no `default` setting. Matching no rule means no
 * permissions, and that is not configurable — a default that can be widened
 * eventually is, and the failure is silent.
 */
export function definePolicy<const T extends PolicySpec>(
  spec: T & {
    rules: ReadonlyArray<Rule<RolesIn<T>>>;
    servers?: Readonly<Record<string, ServerSpec<PermissionsIn<T>>>>;
    boundaries?: ReadonlyArray<Boundary<PermissionsIn<T>>>;
  },
): Policy<PermissionsIn<T>> {
  const catalogue = parseTopLevel(spec);
  const roles = parseRoles(spec.roles, catalogue);

  // Validated once here rather than per request, so a malformed policy fails on
  // boot instead of quietly refusing one person on a Tuesday.
  const parsedRules = spec.rules.map((rule, index) =>
    parseRule(rule, `Policy rule ${index}`, { index, roles }),
  );

  // Without a catalogue, the roles are the catalogue: a price nobody can be granted is a typo or a gap.
  const granted = catalogue ?? [...new Set([...roles.values()].flat())];
  const known = new Set(granted);
  const from = catalogue === undefined ? 'no role grants it' : 'it is absent from the permission catalogue';

  // `PermissionsIn<T>` is computed from the catalogue, or else the role lists, in `spec`; a role granting '*' grants any price.
  const grantable: Grantable<PermissionsIn<T>> = {
    prices: (permission): permission is PermissionsIn<T> => known.has(permission) || known.has('*'),
    from,
  };

  const boundaries = parseBoundaries(spec.boundaries, { known, from });

  rejectDuplicateIds(parsedRules);
  rejectDuplicateIds([...parsedRules, ...boundaries], 'rule or boundary');

  const servers = parseServers(spec.servers, grantable);
  const analysis = compileRules(parsedRules, roles, boundaries);

  // One evaluation, every caller: the gate, `explain` and the access analysis
  // all read the same answers to the same facts.
  const evaluate = (identity: Identity) => {
    const outcome = analysis.evaluate(projectIdentity(identity, analysis.atoms));
    const matched = outcome.matched.map((rule) => parsedRules[rule.index] ?? missingRule(rule.index));
    const deniedBy = outcome.deniedBy === undefined ? undefined : parsedRules[outcome.deniedBy.index];

    const boundedBy = outcome.boundedBy.map((boundary) => ({
      id: boundary.id,
      index: boundary.index,
      allow: [...boundary.allow],
    }));

    return {
      matched,
      deniedBy,
      boundedBy,
      principal: createPrincipal(identity, outcome.roles, outcome.permissions),
    };
  };

  const policy = (identity: Identity): Principal<PermissionsIn<T>> => evaluate(identity).principal;

  const explain = (identity: Identity): Explanation<PermissionsIn<T>> => {
    const { matched, deniedBy, boundedBy, principal } = evaluate(identity);

    const explanation: Explanation<PermissionsIn<T>> = {
      principal,
      matched: matched.map((rule) => toMatchedRule(rule)),
    };

    if (deniedBy) {
      explanation.deniedBy = toMatchedRule(deniedBy);
    }

    if (boundedBy.length > 0) {
      explanation.boundedBy = boundedBy;
    }

    return explanation;
  };

  return Object.assign(policy, {
    roles,
    permissions: granted.filter((permission): permission is PermissionsIn<T> => permission !== '*'),
    explain,
    servers,
    document: deepFreeze(documentOf({ catalogue, roles, rules: parsedRules, servers, boundaries })),
    analysis,
  });
}

/** Any object: `definePolicy` then checks every field of it. */
const POLICY_INPUT = z.custom<PolicySpec>((value) => anObject.safeParse(value).success);

/**
 * A policy from a value TypeScript cannot see into: parsed JSON, a database row, an
 * environment variable. It runs every check `definePolicy` runs. Given `permissions`,
 * those are the catalogue: a role or price naming anything else fails here, and the
 * result is typed by them.
 */
export function parsePolicy(input: Json): Policy;
export function parsePolicy<const P extends string>(input: Json, permissions: ReadonlyArray<P>): Policy<P>;
export function parsePolicy(input: Json, permissions?: ReadonlyArray<string>): Policy {
  const parsed = POLICY_INPUT.safeParse(input);

  if (!parsed.success) {
    throw new Error('Policy must be an object.');
  }

  if (permissions === undefined || parsed.data.permissions === undefined) {
    return definePolicy(permissions === undefined ? parsed.data : { ...parsed.data, permissions });
  }

  // The document's own list, checked by definePolicy before it is compared.
  const policy = definePolicy(parsed.data);
  const declared = policy.document.permissions ?? [];

  if (!sameMembers(declared, permissions)) {
    throw new Error(
      `Policy 'permissions' lists ${declared.join(', ')}, but the code expects ${permissions.join(', ')}.`,
    );
  }

  return policy;
}

function sameMembers(a: ReadonlyArray<string>, b: ReadonlyArray<string>): boolean {
  const left = new Set(a);
  const right = new Set(b);

  return left.size === right.size && [...left].every((item) => right.has(item));
}

const VERSION = z.literal(1).optional();

/** The top level's shape, and the permission catalogue when there is one. */
function parseTopLevel(spec: PolicySpec): ReadonlyArray<string> | undefined {
  if (!anObject.safeParse(spec).success) {
    throw new Error('Policy must be an object.');
  }

  rejectUnknownFields(Object.keys(spec), TOP_LEVEL, 'Policy');

  if (!VERSION.safeParse(spec.version).success) {
    throw new Error("Policy 'version' must be 1, the only document format there is.");
  }

  if (!anObject.safeParse(spec.roles).success) {
    throw new Error("Policy 'roles' must be an object.");
  }

  if (!anArray.safeParse(spec.rules).success) {
    throw new TypeError("Policy 'rules' must be an array.");
  }

  const catalogue =
    spec.permissions === undefined ? undefined : stringList(spec.permissions, "Policy 'permissions'");

  if (catalogue?.includes('*') === true) {
    throw new Error("Policy 'permissions' must name concrete permissions, not '*'.");
  }

  return catalogue;
}

function rejectDuplicateIds(rules: ReadonlyArray<{ id: string }>, what = 'rule'): void {
  const ids = new Set<string>();

  for (const rule of rules) {
    if (ids.has(rule.id)) {
      throw new Error(`Policy ${what} id '${rule.id}' is used twice; ids name one ${what} each.`);
    }

    ids.add(rule.id);
  }
}

function missingRule(index: number): never {
  throw new Error(`Policy rule ${index} is out of range; the compiled rules disagree with the document.`);
}

/** What a boundary may allow: only what some role, or the catalogue, names. */
type Allowable = { known: ReadonlySet<string>; from: string };

function parseBoundaries(spec: PolicySpec['boundaries'], grantable: Allowable): Array<ParsedBoundary> {
  if (spec === undefined) {
    return [];
  }

  if (!anArray.safeParse(spec).success) {
    throw new TypeError("Policy 'boundaries' must be an array.");
  }

  return spec.map((boundary, index) => {
    const at = `Policy boundary ${index}`;

    if (!anObject.safeParse(boundary).success) {
      throw new Error(`${at} must be an object.`);
    }

    rejectUnknownFields(Object.keys(boundary), ['id', 'match', 'allow'], at);

    if (boundary.id !== undefined && !nonEmpty.safeParse(boundary.id).success) {
      throw new Error(`${at} 'id' must be a non-empty string.`);
    }

    const allow = stringList(boundary.allow, `${at} 'allow'`);
    const ungrantable = allow.find((permission) => !grantable.known.has(permission));

    if (ungrantable !== undefined) {
      throw new Error(`${at} allows '${ungrantable}', but ${grantable.from}.`);
    }

    return {
      index,
      id: boundary.id ?? `boundaries[${index}]`,
      match: validateMatch(boundary.match, at),
      allow,
    };
  });
}

function parseRoles(
  spec: PolicySpec['roles'],
  catalogue: ReadonlyArray<string> | undefined,
): Map<string, ReadonlyArray<string>> {
  const roles = new Map<string, ReadonlyArray<string>>();

  for (const [role, permissions] of Object.entries(spec)) {
    if (role === '') {
      throw new Error('Policy role names must not be empty.');
    }

    const validated = stringList(permissions, `Policy role '${role}'`);

    if (validated.includes('*') && validated.length > 1) {
      throw new Error(`Policy role '${role}' grants '*' and must not list redundant permissions.`);
    }

    const unknown = validated.find(
      (permission) => permission !== '*' && catalogue !== undefined && !catalogue.includes(permission),
    );

    if (unknown !== undefined) {
      throw new Error(
        `Policy role '${role}' grants '${unknown}', which is absent from the permission catalogue.`,
      );
    }

    roles.set(role, validated);
  }

  return roles;
}

function parseRule(
  rule: Rule,
  at: string,
  { index, roles }: { index: number; roles: ReadonlyMap<string, ReadonlyArray<string>> },
): ParsedRule {
  if (!anObject.safeParse(rule).success) {
    throw new Error(`${at} must be an object.`);
  }

  rejectUnknownFields(Object.keys(rule), ['id', 'match', 'role', 'deny'], at);

  if (rule.id !== undefined && !nonEmpty.safeParse(rule.id).success) {
    throw new Error(`${at} 'id' must be a non-empty string.`);
  }

  if (!z.boolean().optional().safeParse(rule.deny).success) {
    throw new Error(`${at} 'deny' must be a boolean.`);
  }

  if (rule.deny !== true && rule.role === undefined) {
    throw new Error(`${at} grants nothing: it needs a 'role' or 'deny: true'.`);
  }

  const named = roleNames(rule.role, at);
  const undefinedRole = named.find((role) => !roles.has(role));

  if (undefinedRole !== undefined) {
    throw new Error(`${at} names role '${undefinedRole}', which is not defined.`);
  }

  return {
    index,
    id: rule.id ?? `rules[${index}]`,
    match: validateMatch(rule.match, at),
    deny: rule.deny === true,
    roles: named,
  };
}

function toMatchedRule(rule: ParsedRule): MatchedRule {
  return { id: rule.id, index: rule.index, match: rule.match, roles: [...rule.roles], deny: rule.deny };
}

/** A typed permission vocabulary for async authorizers that do not use a static policy. */
export function definePermissions<const P extends ReadonlyArray<string>>(
  permissions: P,
): PermissionCatalog<P[number]> {
  const catalogue = stringList(permissions, 'Permission catalogue');

  if (catalogue.includes('*')) {
    throw new Error("Permission catalogue must name concrete permissions, not '*'.");
  }

  return { permissions: catalogue };
}

/** Build a sound principal from an external entitlement decision. */
export function createPrincipal<P extends string>(
  identity: Identity,
  roles: ReadonlyArray<string>,
  permissions: ReadonlyArray<P | '*'>,
): Principal<P> {
  if (!anObject.safeParse(identity).success || !nonEmpty.safeParse(identity.sub).success) {
    throw new Error('Principal identity needs a non-empty subject.');
  }

  if (!nonEmpty.safeParse(identity.issuer).success) {
    throw new Error('Principal identity needs a non-empty issuer.');
  }

  if (identity.email !== undefined && identity.email.length === 0) {
    throw new Error('Principal identity email must not be empty.');
  }

  const heldRoles = stringList(roles, 'Principal roles');
  const heldPermissions = stringList(permissions, 'Principal permissions');
  const wildcard = heldPermissions.includes('*');

  return {
    issuer: identity.issuer,
    sub: identity.sub,
    email: identity.email,
    domain: identity.domain,
    ...agentOf({ client: identity.client, actor: ACTOR.safeParse(identity.claims).data?.act.sub }),
    roles: heldRoles,
    permissions: heldPermissions,
    can: (permission) => wildcard || heldPermissions.includes(permission),
  };
}

/** The agent a call came through: the vouched-for client, and the actor a token exchange recorded. */
export type Agent = { client?: string; actor?: string };

const ACTOR = z.object({ act: z.object({ sub: z.string().min(1) }) });

/** The agent fields that carry a value: an absent one is left out of a principal and of every event, never written empty. */
export function agentOf(agent: { client?: string | undefined; actor?: string | undefined }): Agent {
  const named: Agent = {};

  if (agent.client !== undefined && agent.client !== '') {
    named.client = agent.client;
  }

  if (agent.actor !== undefined && agent.actor !== '') {
    named.actor = agent.actor;
  }

  return named;
}

/** The entries of a permission or role list, deduplicated, after checking each is a non-empty string. */
function stringList<S extends string>(value: ReadonlyArray<S>, at: string): Array<S> {
  // The declared type is what a literal policy promises; one parsed from JSON can be anything.
  if (!anArray.safeParse(value).success) {
    throw new TypeError(`${at} must be an array of permission strings.`);
  }

  const result: Array<S> = [];

  for (const entry of value) {
    if (!nonEmpty.safeParse(entry).success) {
      throw new Error(`${at} must be an array of non-empty permission strings.`);
    }

    // Deduplicated rather than refused. Everything downstream is a set, so a
    // repeat changes nothing, and failing the boot over it punishes a policy
    // assembled from JSON where a harmless repeat is somebody else's problem.
    if (!result.includes(entry)) {
      result.push(entry);
    }
  }

  return result;
}

const roleList = z.union([nonEmpty.transform((role) => [role]), z.array(nonEmpty).min(1)]);

function roleNames(value: Rule['role'], at: string): Array<string> {
  if (value === undefined) {
    return [];
  }

  const parsed = roleList.safeParse(value);

  if (!parsed.success) {
    throw new Error(`${at} 'role' must be a non-empty role name or array of role names.`);
  }

  return [...new Set(parsed.data)];
}

const claimEntries = z.record(nonEmpty, nonEmpty);

function validateMatch(value: Match | undefined, at: string): Match {
  if (value === undefined) {
    return {};
  }

  if (!anObject.safeParse(value).success) {
    throw new Error(`${at} 'match' must be an object.`);
  }

  rejectUnknownFields(Object.keys(value), [...MATCH_FIELDS, 'claim'], `${at} match`);

  const invalid = MATCH_FIELDS.find((key) => !nonEmpty.optional().safeParse(value[key]).success);

  if (invalid !== undefined) {
    throw new Error(`${at} match '${invalid}' must be a non-empty string.`);
  }

  if (value.email !== undefined && !EMAIL.safeParse(value.email).success) {
    throw new Error(`${at} match 'email' must be an address with an '@'.`);
  }

  if (value.claim !== undefined) {
    if (!anObject.safeParse(value.claim).success) {
      throw new Error(`${at} match 'claim' must be an object.`);
    }

    if (!claimEntries.safeParse(value.claim).success) {
      throw new Error(`${at} match claim entries must have non-empty string names and values.`);
    }
  }

  return value;
}

export type Drift = {
  /** A capability no role can reach. Fatal: it is dead code that looks live. */
  error?: string;
  /**
   * A permission no capability requires. A warning rather than a failure, because
   * granting a role ahead of the tool that uses it is how a staged rollout
   * works, and failing the boot on it just teaches people to add dummy tools.
   */
  warning?: string;
};

/**
 * Compare what the tools demand against what the roles grant.
 *
 * A gateway cannot run this check at all — it does not learn the tool list
 * until traffic arrives, and its rules were never compiled alongside the
 * implementation.
 */
export function reconcile(
  roles: ReadonlyMap<string, ReadonlyArray<string>>,
  required: ReadonlyMap<string, string>,
): Drift {
  const grantedBy = new Map<string, Array<string>>();

  for (const [role, permissions] of roles) {
    for (const permission of permissions) {
      grantedBy.set(permission, [...(grantedBy.get(permission) ?? []), role]);
    }
  }

  const wildcard = grantedBy.has('*');

  const unreachable = wildcard ? [] : [...required].filter(([, permission]) => !grantedBy.has(permission));

  const unused = [...grantedBy]
    .filter(([permission]) => permission !== '*')
    .filter(([permission]) => ![...required.values()].includes(permission));

  const drift: Drift = {};

  if (unreachable.length > 0) {
    const report = ['MCP policy validation failed', '', 'Unreachable capability:'];

    for (const [tool, permission] of unreachable) {
      report.push(`  ${tool}`, `    requires: ${permission}`, '    granted by: no role', '');
    }

    drift.error = report.join('\n');
  }

  if (unused.length > 0) {
    const report = ['MCP policy has unused permissions:'];

    for (const [permission, byRoles] of unused) {
      const by = byRoles.map((role) => `"${role}"`).join(', ');
      report.push(
        `  ${permission}`,
        `    granted by: ${by}`,
        '    required by: no registered capability',
        '',
      );
    }

    drift.warning = report.join('\n');
  }

  return drift;
}
