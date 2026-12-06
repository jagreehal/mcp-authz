import { z } from 'zod';
import type { Identity } from './identity';

// The input to every policy, re-exported so `mcp-authz/policy` is usable
// without reaching back into the MCP half of the package.
export type { Identity } from './identity';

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
  roles: Array<string>;
  permissions: Array<string>;
  /** A method rather than an array check because it honours a `*` grant. */
  can: (permission: P) => boolean;
};

/** Everything a rule can match on. All present fields must match. */
export type Match = {
  issuer?: string;
  sub?: string;
  email?: string;
  domain?: string;
  /**
   * A claim name, or a dotted path into a nested one (`org.id`). A namespaced
   * name containing dots is matched literally first, so Auth0's
   * `https://acme.com/groups` works as written. A scalar claim must equal the
   * value; an array claim must contain it, which is how group lists match.
   */
  claim?: Record<string, string>;
};

export type Rule<R extends string = string> = {
  /** Omit to match every authenticated caller. */
  match?: Match;
  role?: R | ReadonlyArray<R>;
  /** Matched by a deny rule and the principal gets nothing, whatever else says. */
  deny?: boolean;
};

export type PolicySpec = {
  /**
   * Optional source-of-truth permission catalogue. Required for a policy whose
   * roles grant only `*`; otherwise TypeScript has no literal names to infer.
   */
  permissions?: ReadonlyArray<string>;
  roles: Record<string, ReadonlyArray<string>>;
  rules: ReadonlyArray<Rule>;
};

/** One rule that matched, pointed back at the line an administrator edits. */
export type MatchedRule = {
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

/**
 * A policy from a plain object.
 *
 * Written inline as a literal, the permission names become a string-literal
 * union, so a tool requiring `cases:wrtie` fails to compile. Handed
 * `JSON.parse(process.env.MCP_POLICY)` or a parsed YAML file the same call
 * still validates its shape and still reconciles against the tools at boot —
 * it just cannot type-check names TypeScript never sees. Nothing here reads the
 * environment or the filesystem: how an application loads configuration is the
 * application's business.
 *
 * There is deliberately no `default` setting. Matching no rule means no
 * permissions, and that is not configurable — a default that can be widened
 * eventually is, and the failure is silent.
 */
export function definePolicy<const T extends PolicySpec>(
  spec: T & { rules: ReadonlyArray<Rule<RolesIn<T>>> },
): Policy<PermissionsIn<T>> {
  if (!anObject.safeParse(spec).success) {
    throw new Error('Policy must be an object.');
  }

  rejectUnknownFields(Object.keys(spec), ['permissions', 'roles', 'rules'], 'Policy');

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

  const roles = parseRoles(spec.roles, catalogue === undefined ? undefined : new Set(catalogue));

  // Validated once here rather than per request, so a malformed policy fails on
  // boot instead of quietly refusing one person on a Tuesday.
  const rules = spec.rules.map((rule, index) => parseRule(rule, `Policy rule ${index}`, { index, roles }));

  // One evaluation, two callers. `explain` reading a second implementation is
  // how the answer starts disagreeing with the decision.
  const evaluate = (identity: Identity) => {
    const matched = rules.filter((rule) => matches(rule.match, identity));
    const deniedBy = matched.find((rule) => rule.deny);

    const held = deniedBy ? [] : [...new Set(matched.flatMap((rule) => rule.roles))];
    const permissions = deniedBy ? [] : [...new Set(held.flatMap((role) => [...(roles.get(role) ?? [])]))];

    return { matched, deniedBy, principal: createPrincipal(identity, held, permissions) };
  };

  const policy = (identity: Identity): Principal<PermissionsIn<T>> => evaluate(identity).principal;

  const explain = (identity: Identity): Explanation<PermissionsIn<T>> => {
    const { matched, deniedBy, principal } = evaluate(identity);

    const explanation: Explanation<PermissionsIn<T>> = {
      principal,
      matched: matched.map((rule) => toMatchedRule(rule)),
    };

    if (deniedBy) {
      explanation.deniedBy = toMatchedRule(deniedBy);
    }

    return explanation;
  };

  const granted = catalogue ?? [...new Set([...roles.values()].flat())];

  // `PermissionsIn<T>` is computed from the catalogue, or else the role lists, in `spec`.
  const isGrantable = (permission: string): permission is PermissionsIn<T> =>
    permission !== '*' && granted.includes(permission);

  return Object.assign(policy, {
    roles,
    permissions: granted.filter((permission) => isGrantable(permission)),
    explain,
  });
}

function parseRoles(
  spec: PolicySpec['roles'],
  known: ReadonlySet<string> | undefined,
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
      (permission) => permission !== '*' && known !== undefined && !known.has(permission),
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

type ParsedRule = { index: number; match: Match; deny: boolean; roles: Array<string> };

function parseRule(
  rule: Rule,
  at: string,
  { index, roles }: { index: number; roles: ReadonlyMap<string, ReadonlyArray<string>> },
): ParsedRule {
  if (!anObject.safeParse(rule).success) {
    throw new Error(`${at} must be an object.`);
  }

  rejectUnknownFields(Object.keys(rule), ['match', 'role', 'deny'], at);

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

  return { index, match: validateMatch(rule.match, at), deny: rule.deny === true, roles: named };
}

function toMatchedRule(rule: ParsedRule): MatchedRule {
  return { index: rule.index, match: rule.match, roles: [...rule.roles], deny: rule.deny };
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
    roles: heldRoles,
    permissions: heldPermissions,
    can: (permission) => wildcard || heldPermissions.includes(permission),
  };
}

const nonEmpty = z.string().min(1);

/** Any non-null, non-array object, whatever its prototype. */
const anObject = z.looseObject({});
const anArray = z.array(z.unknown());

function rejectUnknownFields(
  keys: ReadonlyArray<string>,
  allowed: ReadonlyArray<string>,
  subject: string,
): void {
  const unknown = keys.find((key) => !allowed.includes(key));

  if (unknown !== undefined) {
    throw new Error(`${subject} has unknown field '${unknown}'.`);
  }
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

const MATCH_FIELDS = ['issuer', 'sub', 'email', 'domain'] as const;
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

function matches(match: Match, identity: Identity): boolean {
  return identityMatches(match, identity) && claimsMatch(match.claim ?? {}, identity.claims);
}

function identityMatches(match: Match, identity: Identity): boolean {
  if (match.issuer !== undefined && match.issuer !== identity.issuer) {
    return false;
  }

  if (match.sub !== undefined && match.sub !== identity.sub) {
    return false;
  }

  if (match.email !== undefined && (!identity.emailVerified || !equalsFold(match.email, identity.email))) {
    return false;
  }

  return match.domain === undefined || equalsFold(match.domain, domainOf(identity));
}

function claimsMatch(expected: Record<string, string>, claims: Identity['claims']): boolean {
  return Object.entries(expected).every(([path, value]) => {
    const actual = claimAt(claims, path);

    return Array.isArray(actual) ? actual.includes(value) : actual === value;
  });
}

function equalsFold(a: string, b: string | undefined): boolean {
  return b !== undefined && a.toLowerCase() === b.toLowerCase();
}

/** The `hd` claim when the AS passes it, otherwise whatever follows the `@`. */
function domainOf(identity: Identity): string | undefined {
  if (!identity.emailVerified || identity.email === undefined || identity.email === '') {
    return undefined;
  }

  if (identity.domain !== undefined && identity.domain !== '') {
    return identity.domain;
  }

  const at = identity.email.lastIndexOf('@');

  return at === -1 ? undefined : identity.email.slice(at + 1);
}

/** What a claim can be compared against: a scalar must equal, a list must contain. */
const claimLeaf = z.union([
  z.string(),
  z.array(z.unknown()).transform((items) => items.flatMap((item) => z.string().safeParse(item).data ?? [])),
]);

/** What a dotted path can step into. */
const claimContainer = z.union([z.array(z.unknown()), anObject]);

/**
 * A literal claim name wins over a dotted path, because the namespaced claims
 * an IdP actually emits are full of dots — Auth0 writes group memberships to
 * `https://acme.com/groups`, and splitting that on `.` finds nothing.
 */
function claimAt(claims: Identity['claims'], path: string): string | Array<string> | undefined {
  if (path in claims) {
    return claimLeaf.safeParse(claims[path]).data;
  }

  const keys = path.split('.');
  const last = keys.pop() ?? '';
  let current: ClaimContainer | undefined = claims;

  for (const key of keys) {
    if (current === undefined) {
      return undefined;
    }

    current = memberOf(current, key, claimContainer);
  }

  return current === undefined ? undefined : memberOf(current, last, claimLeaf);
}

type ClaimContainer = z.infer<typeof claimContainer>;

/** One step down a dotted path, kept only when it is what `schema` expects next. */
function memberOf<T>(container: ClaimContainer, key: string, schema: z.ZodType<T>): T | undefined {
  return schema.safeParse(Array.isArray(container) ? container[Number(key)] : container[key]).data;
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
