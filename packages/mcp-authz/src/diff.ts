import { atomKey, emailDomain, projectIdentity } from './atoms';
import { approvalApplies, argumentWitnessCount, argumentWitnesses } from './conditions';
import { unusedString } from './unused-string';
import type { ArgumentWitness } from './conditions';
import type { Atom } from './atoms';
import type { CompiledPolicy, Decision, Effect } from './compile';
import type { Identity } from './identity';

/**
 * What a policy change does to who can reach what.
 *
 * Both policies decide from the answers to a list of facts (`atoms`), never
 * from the identity itself. So the analysis takes the facts either policy asks
 * about and tries every combination of answers that one identity could give:
 * covering every combination covers every identity. The only constraints are
 * certain ones (one issuer, one subject, one verified email and its domain), so
 * a combination no real token could produce can only cause a spurious
 * "expanded", never a false "unchanged".
 */

/** One capability whose decision moved, with someone it moved for. */
export type AccessChange = {
  server: string;
  label: string;
  before: Decision;
  after: Decision;
  /** An identity this change applies to. */
  witness: Identity;
  /** How many identity classes saw this same move. */
  classes: number;
  /** For a change that depends on the call's arguments: arguments it applies to. */
  arguments?: ArgumentWitness;
};

export type AccessDiff =
  | { status: 'unchanged'; exhaustive: true; classes: number }
  | { status: 'restricted'; exhaustive: true; classes: number; removed: Array<AccessChange> }
  | {
      status: 'expanded';
      exhaustive: true;
      classes: number;
      added: Array<AccessChange>;
      removed: Array<AccessChange>;
    }
  | { status: 'indeterminate'; exhaustive: false; reason: 'enumeration-limit'; classes: number };

export type DiffOptions = {
  /** The most identity classes, and argument combinations for one capability, to try before giving up as `indeterminate`. 2^16 by default. */
  limit?: number;
};

const RANK: Readonly<Record<Effect, number>> = { deny: 0, 'require-approval': 1, allow: 2 };

/** One identity class: an answer to each fact, and an identity that gives those answers. */
export type IdentityClass = { truth: ReadonlyArray<boolean>; atoms: ReadonlyArray<Atom>; witness: Identity };

type Mailbox = { email?: string; domain?: string };

type Dimensions = {
  atoms: ReadonlyArray<Atom>;
  issuers: ReadonlyArray<string | undefined>;
  subs: ReadonlyArray<string | undefined>;
  clients: ReadonlyArray<string | undefined>;
  mailboxes: ReadonlyArray<Mailbox>;
  claims: ReadonlyArray<Extract<Atom, { field: 'claim' }>>;
};

/** Stands in for any value a rule does not name. */
const OTHER = 'mcp-authz-unnamed';

/** Every fact either policy asks about, once each. */
function atomsOf(policies: ReadonlyArray<CompiledPolicy>): Array<Atom> {
  const seen = new Map<string, Atom>();

  for (const atom of policies.flatMap((compiled) => compiled.policy.analysis.atoms)) {
    seen.set(atomKey(atom), atom);
  }

  return [...seen.values()];
}

function valuesOf(
  atoms: ReadonlyArray<Atom>,
  field: 'issuer' | 'sub' | 'client' | 'email' | 'domain',
): Array<string> {
  return atoms.flatMap((atom) => (atom.field === field ? [atom.value] : []));
}

function dimensionsOf(policies: ReadonlyArray<CompiledPolicy>): Dimensions {
  const atoms = atomsOf(policies);
  const emails = valuesOf(atoms, 'email');
  const domains = valuesOf(atoms, 'domain');

  return {
    atoms,
    issuers: [undefined, ...valuesOf(atoms, 'issuer')],
    subs: [undefined, ...valuesOf(atoms, 'sub')],
    // No client is a class of its own: an issuer not trusted to vouch for one sets none.
    clients: [undefined, ...valuesOf(atoms, 'client')],
    // A verified email fixes its domain; someone else at a named domain is a class of its own.
    mailboxes: [
      {},
      ...emails.map((email) => ({ email, domain: emailDomain(email) })),
      ...domains.map((domain) => ({ domain })),
    ],
    claims: atoms.filter((atom): atom is Extract<Atom, { field: 'claim' }> => atom.field === 'claim'),
  };
}

function countOf(dimensions: Dimensions): number {
  return (
    dimensions.issuers.length *
    dimensions.subs.length *
    dimensions.clients.length *
    dimensions.mailboxes.length *
    2 ** dimensions.claims.length
  );
}

/** A local part no rule names, so the witness at a domain matches no one's email rule by accident. */
function strangerAt(domain: string, atoms: ReadonlyArray<Atom>): string {
  const taken = valuesOf(atoms, 'email').flatMap((email) =>
    emailDomain(email) === domain ? [email.slice(0, email.lastIndexOf('@'))] : [],
  );

  return `${unusedString('someone', taken)}@${domain}`;
}

function claimsFrom(held: ReadonlyArray<Extract<Atom, { field: 'claim' }>>): Identity['claims'] {
  const byPath = new Map<string, Array<string>>();

  for (const atom of held) {
    byPath.set(atom.path, [...(byPath.get(atom.path) ?? []), atom.value]);
  }

  // A literal claim name is read before a dotted path, so writing each path literally reaches it.
  return Object.fromEntries(
    [...byPath].map(([path, values]): [string, string | Array<string>] => [
      path,
      values.length > 1 ? values : values.join(''),
    ]),
  );
}

/** A verified email for this mailbox: its own, or a stranger's at its domain. */
function emailFor(mailbox: Mailbox, atoms: ReadonlyArray<Atom>): string | undefined {
  return mailbox.email ?? (mailbox.domain === undefined ? undefined : strangerAt(mailbox.domain, atoms));
}

function witnessOf(dimensions: Dimensions, choice: ReadonlyArray<number>, claimBits: number): Identity {
  const [issuer, sub, client, mailbox] = [
    dimensions.issuers[choice[0] ?? 0],
    dimensions.subs[choice[1] ?? 0],
    dimensions.clients[choice[2] ?? 0],
    dimensions.mailboxes[choice[3] ?? 0] ?? {},
  ];

  const email = emailFor(mailbox, dimensions.atoms);

  // Stand-ins for "none of the named ones" must not be one of them.
  const identity: Identity = {
    issuer: issuer ?? unusedString(`https://${OTHER}.invalid`, valuesOf(dimensions.atoms, 'issuer')),
    sub: sub ?? unusedString(OTHER, valuesOf(dimensions.atoms, 'sub')),
    emailVerified: email !== undefined,
    claims: claimsFrom(dimensions.claims.filter((_, bit) => (claimBits >> bit) % 2 === 1)),
  };

  if (email !== undefined) {
    identity.email = email;
  }

  if (client !== undefined) {
    identity.client = client;
  }

  return identity;
}

/** Every combination of one index per dimension, the last varying fastest. */
function* choicesOf(sizes: ReadonlyArray<number>): Generator<Array<number>> {
  const choice = sizes.map(() => 0);

  for (;;) {
    yield [...choice];

    let position = sizes.length - 1;

    while (position >= 0 && (choice[position] ?? 0) + 1 >= (sizes[position] ?? 1)) {
      choice[position] = 0;
      position -= 1;
    }

    if (position < 0) {
      return;
    }

    choice[position] = (choice[position] ?? 0) + 1;
  }
}

/**
 * Every identity class the facts of these policies distinguish, lazily. Each
 * comes with a concrete identity; `truth` is what that identity answers.
 */
export function* enumerateIdentityClasses(policies: ReadonlyArray<CompiledPolicy>): Generator<IdentityClass> {
  const dimensions = dimensionsOf(policies);

  const sizes = [dimensions.issuers, dimensions.subs, dimensions.clients, dimensions.mailboxes].map(
    (values) => values.length,
  );

  for (const choice of choicesOf(sizes)) {
    for (let claimBits = 0; claimBits < 2 ** dimensions.claims.length; claimBits += 1) {
      const witness = witnessOf(dimensions, choice, claimBits);

      yield { atoms: dimensions.atoms, truth: projectIdentity(witness, dimensions.atoms), witness };
    }
  }
}

/** This class's answers in the order one policy numbers its facts. */
function truthFor(compiled: CompiledPolicy, identityClass: IdentityClass): Array<boolean> {
  const position = new Map(identityClass.atoms.map((atom, index) => [atomKey(atom), index]));

  return compiled.policy.analysis.atoms.map(
    (atom) => identityClass.truth[position.get(atomKey(atom)) ?? -1] ?? false,
  );
}

function labelsOf(policies: ReadonlyArray<CompiledPolicy>): Array<[string, string]> {
  const keys = new Map<string, [string, string]>();

  for (const compiled of policies) {
    for (const [server, served] of compiled.servers) {
      for (const label of served.capabilities.keys()) {
        keys.set(JSON.stringify([server, label]), [server, label]);
      }
    }
  }

  return [...keys.values()].toSorted(([a, x], [b, y]) => (a === b ? x.localeCompare(y) : a.localeCompare(b)));
}

type Tally = { added: Map<string, AccessChange>; removed: Map<string, AccessChange> };

function record(tally: Tally, change: Omit<AccessChange, 'classes'>): void {
  const moved = RANK[change.after.effect] - RANK[change.before.effect];
  const bucket = moved > 0 ? tally.added : tally.removed;
  const key = JSON.stringify([change.server, change.label, change.before.effect, change.after.effect]);
  const seen = bucket.get(key);

  if (seen === undefined) {
    bucket.set(key, { ...change, classes: 1 });
  } else {
    seen.classes += 1;
  }
}

/** A decision for one call: a conditional approval the arguments do not meet is an allow. */
function atArguments(decision: Decision, args: ArgumentWitness | undefined): Decision {
  return decision.effect === 'require-approval' &&
    decision.when !== undefined &&
    args !== undefined &&
    !approvalApplies(decision.when, args)
    ? { effect: 'allow', permission: decision.permission }
    : decision;
}

/**
 * Where two decisions differ, trying every argument value their conditions
 * tell apart, or `undefined` when there are more than `limit` of those to try.
 */
function argumentChanges(
  { was, is }: { was: Decision; is: Decision },
  limit: number,
): Array<{ before: Decision; after: Decision; arguments?: ArgumentWitness }> | undefined {
  const conditions = [was, is].flatMap((decision) =>
    decision.effect === 'require-approval' ? [...(decision.when ?? [])] : [],
  );

  if (conditions.length === 0) {
    return was.effect === is.effect ? [] : [{ before: was, after: is }];
  }

  // Counted first: the combinations multiply across arguments, and are only built when few enough.
  if (argumentWitnessCount(conditions) > limit) {
    return undefined;
  }

  return argumentWitnesses(conditions).flatMap((args) => {
    const [before, after] = [atArguments(was, args), atArguments(is, args)];

    return before.effect === after.effect ? [] : [{ before, after, arguments: args }];
  });
}

/**
 * Who gains or loses access to what between two compiled policies. Fails
 * closed: past `limit` classes the answer is `indeterminate`, which
 * `introducesAccess` treats as an expansion.
 */
export function diffPolicy(before: CompiledPolicy, after: CompiledPolicy, options?: DiffOptions): AccessDiff {
  const classes = countOf(dimensionsOf([before, after]));
  const limit = options?.limit ?? 2 ** 16;

  const indeterminate: AccessDiff = {
    status: 'indeterminate',
    exhaustive: false,
    reason: 'enumeration-limit',
    classes,
  };

  if (classes > limit) {
    return indeterminate;
  }

  const labels = labelsOf([before, after]);
  const tally: Tally = { added: new Map(), removed: new Map() };

  for (const identityClass of enumerateIdentityClasses([before, after])) {
    const [truthBefore, truthAfter] = [truthFor(before, identityClass), truthFor(after, identityClass)];

    for (const [server, label] of labels) {
      const decided = {
        was: before.decideTruth(truthBefore, server, label),
        is: after.decideTruth(truthAfter, server, label),
      };

      const changes = argumentChanges(decided, limit);

      if (changes === undefined) {
        return indeterminate;
      }

      for (const change of changes) {
        record(tally, { server, label, ...change, witness: identityClass.witness });
      }
    }
  }

  return summarise(tally, classes);
}

function summarise(tally: Tally, classes: number): AccessDiff {
  const added = [...tally.added.values()];
  const removed = [...tally.removed.values()];

  if (added.length > 0) {
    return { status: 'expanded', exhaustive: true, classes, added, removed };
  }

  return removed.length > 0
    ? { status: 'restricted', exhaustive: true, classes, removed }
    : { status: 'unchanged', exhaustive: true, classes };
}

/** Whether `--no-new-access` must fail: anything but a finished analysis that found nothing widened. */
export function introducesAccess(diff: AccessDiff): boolean {
  return diff.status !== 'unchanged' && diff.status !== 'restricted';
}
