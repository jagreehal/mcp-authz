import { z } from 'zod';
import { CONDITIONS } from './conditions';
import type { Condition } from './conditions';
import { SERVER_NAME } from './policy-schema';
import { anObject, nonEmpty, rejectUnknownFields } from './shapes';

/** What each capability of each upstream server costs, as a document writes it and as it is read. */

/**
 * What a capability costs: a permission, a permission and a person's approval,
 * or `false` for nobody. A capability with no entry at all is unassigned, and
 * just as unreachable.
 */
export type CapabilityEntry<P extends string = string> =
  | P
  | false
  | {
      readonly permission: P;
      /** Every call, or only calls whose arguments meet a condition (tools and prompts). */
      readonly approval?: 'always' | { readonly when: ReadonlyArray<Condition> };
    };

/** Every capability one upstream server offers, by kind and name. */
export type ServerSpec<P extends string = string> = {
  readonly tools?: Readonly<Record<string, CapabilityEntry<P>>>;
  readonly prompts?: Readonly<Record<string, CapabilityEntry<P>>>;
  /** Keyed by the resource's name; its URI or URI template comes from the recorded contract. */
  readonly resources?: Readonly<Record<string, CapabilityEntry<P>>>;
  /** Keyed by the skill's name. The price covers `skills/get` and every file under the skill's URI. */
  readonly skills?: Readonly<Record<string, P | false>>;
};

/** A capability's normalised price. */
export type Price<P extends string = string> =
  | {
      permission: P;
      approval: boolean;
      /** With `approval`, only calls whose arguments meet one of these need it. */
      when?: ReadonlyArray<Condition>;
    }
  | 'off';

export type CapabilityKind = 'tool' | 'prompt' | 'resource' | 'skill';

/** One server's capabilities and their prices, by kind. */
export type ServerPrices<P extends string = string> = ReadonlyMap<
  CapabilityKind,
  ReadonlyMap<string, Price<P>>
>;

const KINDS = [
  ['tools', 'tool'],
  ['prompts', 'prompt'],
  ['resources', 'resource'],
  ['skills', 'skill'],
] as const;

/** Whether a price names a permission the policy can grant, and if not, why not. */
export type Grantable<P extends string> = {
  prices: (permission: string) => permission is P;
  from: string;
};

export function parseServers<P extends string>(
  spec: Readonly<Record<string, ServerSpec>> | undefined,
  grantable: Grantable<P>,
): Map<string, ServerPrices<P>> {
  const servers = new Map<string, ServerPrices<P>>();

  if (spec === undefined) {
    return servers;
  }

  if (!anObject.safeParse(spec).success) {
    throw new Error("Policy 'servers' must be an object.");
  }

  for (const [server, kinds] of Object.entries(spec)) {
    if (!SERVER_NAME.safeParse(server).success) {
      throw new Error(`Policy server '${server}' must be letters and digits, joined by single '-' or '_'.`);
    }

    if (!anObject.safeParse(kinds).success) {
      throw new Error(`Policy server '${server}' must be an object.`);
    }

    rejectUnknownFields(
      Object.keys(kinds),
      ['tools', 'prompts', 'resources', 'skills'],
      `Policy server '${server}'`,
    );

    const prices = new Map<CapabilityKind, ReadonlyMap<string, Price<P>>>();

    for (const [field, kind] of KINDS) {
      const entries = parseEntries(kinds[field], `Policy server '${server}' ${field}`, grantable);

      rejectReadApprovals(entries, kind, server);
      prices.set(kind, entries);
    }

    servers.set(server, prices);
  }

  return servers;
}

/** A read has no arguments, so a condition on one could never be judged, and a skill is read, file by file. */
function rejectReadApprovals(
  entries: ReadonlyMap<string, Price<string>>,
  kind: CapabilityKind,
  server: string,
): void {
  const approved = [...entries].find(([, price]) => price !== 'off' && price.approval);

  if (kind === 'skill' && approved !== undefined) {
    throw new Error(
      `Policy server '${server}' skills '${approved[0]}' asks for approval, but a skill is read file by file: price it with a permission or false.`,
    );
  }

  const conditional = [...entries].find(([, price]) => price !== 'off' && price.when !== undefined);

  if (kind === 'resource' && conditional !== undefined) {
    throw new Error(
      `Policy server '${server}' resources '${conditional[0]}' has approval conditions, but a resource read has no arguments: use approval: 'always'.`,
    );
  }
}

const ENTRY_OBJECT = z.strictObject({
  permission: nonEmpty,
  approval: z.union([z.literal('always'), z.strictObject({ when: CONDITIONS })]).optional(),
});

function parseEntries<P extends string>(
  entries: Readonly<Record<string, CapabilityEntry>> | undefined,
  at: string,
  grantable: Grantable<P>,
): Map<string, Price<P>> {
  const prices = new Map<string, Price<P>>();

  if (entries === undefined) {
    return prices;
  }

  if (!anObject.safeParse(entries).success) {
    throw new Error(`${at} must be an object.`);
  }

  for (const [name, entry] of Object.entries(entries)) {
    if (name === '') {
      throw new Error(`${at} has a capability with an empty name.`);
    }

    prices.set(name, grantedPrice(priceOf(entry, `${at} '${name}'`), `${at} '${name}'`, grantable));
  }

  return prices;
}

/** The price, typed to the policy's permissions once one of them is shown to be what it needs. */
function grantedPrice<P extends string>(price: Price<string>, at: string, grantable: Grantable<P>): Price<P> {
  if (price === 'off') {
    return 'off';
  }

  const { permission } = price;

  if (!grantable.prices(permission)) {
    throw new Error(`${at} requires '${permission}', but ${grantable.from}.`);
  }

  return { ...price, permission };
}

function priceOf(entry: CapabilityEntry, at: string): Price<string> {
  if (entry === false) {
    return 'off';
  }

  const named = nonEmpty.safeParse(entry);

  if (named.success) {
    if (named.data === '*') {
      throw new Error(`${at} must name a permission, not '*'.`);
    }

    return { permission: named.data, approval: false };
  }

  const parsed = ENTRY_OBJECT.safeParse(entry);

  if (!parsed.success) {
    throw new Error(
      `${at} must be a permission, false, or { permission, approval: 'always' | { when: [conditions] } }.`,
    );
  }

  const { permission, approval } = parsed.data;

  if (permission === '*') {
    throw new Error(`${at} must name a permission, not '*'.`);
  }

  return approval === undefined || approval === 'always'
    ? { permission, approval: approval === 'always' }
    : { permission, approval: true, when: approval.when };
}

export function entriesOf(
  prices: ReadonlyMap<string, Price<string>> | undefined,
): Record<string, CapabilityEntry> {
  return Object.fromEntries(
    [...(prices ?? [])].map(([name, price]): [string, CapabilityEntry] => {
      if (price === 'off') {
        return [name, false];
      }

      if (!price.approval) {
        return [name, price.permission];
      }

      return [
        name,
        {
          permission: price.permission,
          approval: price.when === undefined ? 'always' : { when: [...price.when] },
        },
      ];
    }),
  );
}
