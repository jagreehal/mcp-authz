import { z } from 'zod';
import type { Identity } from './identity';
import { anObject } from './shapes';

/**
 * The single facts a policy can ask about an identity.
 *
 * A rule's `match` compiles to a list of these, and a rule matches when every
 * one holds. Both the runtime and the access analysis decide from the answers
 * to these questions and nothing else: the runtime asks them of a real
 * identity (`projectIdentity`), and the analysis enumerates every combination
 * of answers. Because the evaluator reads only the answers, covering every
 * combination covers every identity.
 */
export type Atom =
  | { field: 'issuer' | 'sub' | 'client'; value: string }
  | { field: 'email'; value: string }
  | { field: 'domain'; value: string }
  | { field: 'claim'; path: string; value: string };

/** Everything a rule can match on. All present fields must match. */
export type Match = {
  /** Exact and case-sensitive, as OIDC defines it. */
  issuer?: string;
  /** Exact and case-sensitive. With `issuer`, the stable way to name one person. */
  sub?: string;
  /**
   * The agent acting for the caller: the token's `client_id` or `azp`, exact.
   * Present only when the deployment trusts its issuer to vouch for client
   * identity (`trustClientId`); a client cannot assert it in a header.
   */
  client?: string;
  /**
   * A verified email. The part before the `@` is exact, the domain is matched
   * case-insensitively (RFC 5321 leaves the local part to the mailbox owner).
   */
  email?: string;
  /**
   * The domain of a verified email, case-insensitively. Membership of a Google
   * Workspace is a different fact: match it as `claim: { hd: 'acme.com' }`.
   */
  domain?: string;
  /**
   * A claim name, or a dotted path into a nested one (`org.id`). A namespaced
   * name containing dots is matched literally first, so Auth0's
   * `https://acme.com/groups` works as written. A scalar claim must equal the
   * value; an array claim must contain it, which is how group lists match.
   */
  claim?: Record<string, string>;
};

/** Every field of a `Match` but `claim`, which holds a map of its own. */
export const MATCH_FIELDS = ['issuer', 'sub', 'client', 'email', 'domain'] as const;

/** The facts one `match` asks for, normalised the way they are compared. */
export function atomsOf(match: Match): Array<Atom> {
  const atoms: Array<Atom> = [];

  if (match.issuer !== undefined) {
    atoms.push({ field: 'issuer', value: match.issuer });
  }

  if (match.sub !== undefined) {
    atoms.push({ field: 'sub', value: match.sub });
  }

  if (match.client !== undefined) {
    atoms.push({ field: 'client', value: match.client });
  }

  if (match.email !== undefined) {
    atoms.push({ field: 'email', value: normaliseEmail(match.email) });
  }

  if (match.domain !== undefined) {
    atoms.push({ field: 'domain', value: match.domain.toLowerCase() });
  }

  for (const [path, value] of Object.entries(match.claim ?? {})) {
    atoms.push({ field: 'claim', path, value });
  }

  return atoms;
}

/** One key per distinct fact, so two rules asking the same question share its answer. */
export function atomKey(atom: Atom): string {
  return JSON.stringify(
    atom.field === 'claim' ? [atom.field, atom.path, atom.value] : [atom.field, atom.value],
  );
}

/** Whether the fact holds of this identity. The only place an identity is compared with a policy. */
function holds(atom: Atom, identity: Identity): boolean {
  switch (atom.field) {
    case 'issuer': {
      return identity.issuer === atom.value;
    }

    case 'sub': {
      return identity.sub === atom.value;
    }

    case 'client': {
      return identity.client === atom.value;
    }

    case 'email': {
      const email = verifiedEmail(identity);

      return email !== undefined && normaliseEmail(email) === atom.value;
    }

    case 'domain': {
      return verifiedEmailDomain(identity) === atom.value;
    }

    case 'claim': {
      const actual = claimAt(identity.claims, atom.path);

      return Array.isArray(actual) ? actual.includes(atom.value) : actual === atom.value;
    }
  }
}

/** The answers to each fact for one identity: what the evaluator reads, at runtime and in analysis alike. */
export function projectIdentity(identity: Identity, atoms: ReadonlyArray<Atom>): Array<boolean> {
  return atoms.map((atom) => holds(atom, identity));
}

/** The local part as written, the domain in lower case. */
function normaliseEmail(email: string): string {
  const domain = emailDomain(email);

  return domain === undefined ? email : `${email.slice(0, email.lastIndexOf('@'))}@${domain}`;
}

/** The part after the last `@`, lower-cased; nothing without an `@`. */
export function emailDomain(email: string): string | undefined {
  const at = email.lastIndexOf('@');

  return at === -1 ? undefined : email.slice(at + 1).toLowerCase();
}

function verifiedEmail(identity: Identity): string | undefined {
  return identity.emailVerified && identity.email !== undefined && identity.email !== ''
    ? identity.email
    : undefined;
}

/** The domain of the verified email, lower-cased; nothing when the email is unverified or has no `@`. */
function verifiedEmailDomain(identity: Identity): string | undefined {
  const email = verifiedEmail(identity);

  return email === undefined ? undefined : emailDomain(email);
}

/** What a claim can be compared against: a scalar must equal, a list must contain. */
const claimLeaf = z.union([
  z.string(),
  z.array(z.unknown()).transform((items) => items.flatMap((item) => z.string().safeParse(item).data ?? [])),
]);

/** What a dotted path can step into. */
const claimContainer = z.union([z.array(z.unknown()), anObject]);

type ClaimContainer = z.infer<typeof claimContainer>;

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

/** One step down a dotted path, kept only when it is what `schema` expects next. */
function memberOf<T>(container: ClaimContainer, key: string, schema: z.ZodType<T>): T | undefined {
  return schema.safeParse(Array.isArray(container) ? container[Number(key)] : container[key]).data;
}
