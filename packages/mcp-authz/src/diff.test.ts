import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import type { Contracts } from './compile';
import { diffPolicy, introducesAccess } from './diff';
import type { AccessChange, AccessDiff } from './diff';
import type { CapabilityEntry, Identity, PolicySpec, Rule } from './policy';
import { compiled } from './__tests__/proxy-fixture';

const ISSUER = 'https://auth.acme.com';
const OTHER_ISSUER = 'https://login.partner.com';

const CONTRACTS: Contracts = {
  cases: {
    get_case: { name: 'get_case', description: 'Read one case', inputSchema: { type: 'object' } },
    update_case: { name: 'update_case', description: 'Change one case', inputSchema: { type: 'object' } },
    close_case: { name: 'close_case', description: 'Close a case', inputSchema: { type: 'object' } },
  },
};

const ROLES = { reader: ['cases:read'], editor: ['cases:read', 'cases:write'] };

const ALICE_EDITS: Rule = { id: 'alice', match: { issuer: ISSUER, email: 'alice@acme.com' }, role: 'editor' };

const BASE = {
  roles: ROLES,
  rules: [{ id: 'staff', match: { issuer: ISSUER, domain: 'acme.com' }, role: 'reader' }, ALICE_EDITS],
  servers: {
    cases: {
      tools: { get_case: 'cases:read', update_case: { permission: 'cases:write', approval: 'always' } },
    },
  },
} satisfies PolicySpec;

async function diff(before: PolicySpec, after: PolicySpec): Promise<AccessDiff> {
  return diffPolicy(await compiled(before, CONTRACTS), await compiled(after, CONTRACTS));
}

const moves = (changes: ReadonlyArray<AccessChange>): Array<string> =>
  changes.map((change) => `${change.label} ${change.before.effect} -> ${change.after.effect}`);

describe('diffPolicy', () => {
  it('finds nothing between a policy and itself', async () => {
    expect(await diff(BASE, BASE)).toMatchObject({ status: 'unchanged', exhaustive: true });
  });

  it('names who gains access, with someone it happens to', async () => {
    const result = await diff(BASE, {
      ...BASE,
      rules: [{ id: 'staff', match: { issuer: ISSUER, domain: 'acme.com' }, role: 'editor' }, ALICE_EDITS],
    });

    expect(result.status).toBe('expanded');

    if (result.status !== 'expanded') {
      return;
    }

    expect(moves(result.added)).toEqual(['update_case deny -> require-approval']);

    const [change] = result.added;

    expect(change?.witness).toMatchObject({ issuer: ISSUER, emailVerified: true });
    expect(change?.witness.email?.endsWith('@acme.com')).toBe(true);
    expect(introducesAccess(result)).toBe(true);
  });

  it('counts dropping an approval as new access', async () => {
    const result = await diff(BASE, {
      ...BASE,
      servers: { cases: { tools: { get_case: 'cases:read', update_case: 'cases:write' } } },
    });

    expect(result.status === 'expanded' && moves(result.added)).toEqual([
      'update_case require-approval -> allow',
    ]);
  });

  it('counts a newly priced capability that a wildcard role reaches as new access', async () => {
    const admin = {
      ...BASE,
      roles: { ...ROLES, admin: ['*'] },
      rules: [...BASE.rules, { match: { sub: 'root', issuer: ISSUER }, role: 'admin' }],
    };

    const result = await diff(admin, {
      ...admin,
      servers: { cases: { tools: { ...admin.servers.cases.tools, close_case: 'cases:write' } } },
    });

    expect(result.status === 'expanded' && moves(result.added)).toEqual(['close_case deny -> allow']);
    // Editors gain it through cases:write, root through '*': one entry, many classes.
    expect(result.status === 'expanded' && result.added[0]?.classes).toBeGreaterThan(1);
  });

  it('does not mistake a subject the policy names for "anyone else"', async () => {
    // Each of the stand-ins the analysis has used for an unnamed subject, written as a literal.
    for (const sub of ['mcp-authz:unnamed', 'mcp-authz-unnamed']) {
      const before = { ...BASE, rules: [{ match: { issuer: ISSUER, sub }, role: 'reader' }] };
      const after = { ...BASE, rules: [{ match: { issuer: ISSUER }, role: 'reader' }] };
      const result = await diff(before, after);

      expect(result.status).toBe('expanded');
      expect(result.status === 'expanded' && result.added[0]?.witness.sub).not.toBe(sub);
    }
  });

  it('passes a change that only takes access away', async () => {
    const result = await diff(BASE, { ...BASE, rules: [ALICE_EDITS] });

    expect(result.status).toBe('restricted');
    expect(result.status === 'restricted' && moves(result.removed)).toEqual(['get_case allow -> deny']);
    expect(introducesAccess(result)).toBe(false);
  });

  it('fails closed when the analysis cannot finish', async () => {
    const result = diffPolicy(await compiled(BASE, CONTRACTS), await compiled(BASE, CONTRACTS), { limit: 1 });

    expect(result).toMatchObject({ status: 'indeterminate', exhaustive: false, reason: 'enumeration-limit' });
    expect(introducesAccess(result)).toBe(true);
  });

  it('gives up on too many argument combinations before building them', async () => {
    // Five values for each of twelve arguments: 244,140,625 combinations, far past the limit.
    const when = Array.from({ length: 12 }, (_, index) => ({ argument: `a${index}`, above: 20 }));

    const policy = await compiled(
      {
        ...BASE,
        servers: {
          cases: {
            tools: { get_case: 'cases:read', update_case: { permission: 'cases:write', approval: { when } } },
          },
        },
      },
      CONTRACTS,
    );

    const result = diffPolicy(policy, policy);

    expect(result).toMatchObject({ status: 'indeterminate', exhaustive: false, reason: 'enumeration-limit' });
    expect(introducesAccess(result)).toBe(true);
  });
});

// Evidence, not proof: random policies and identities over a small vocabulary.
const EMAILS = ['a@acme.com', 'b@acme.com', 'c@other.com'];

const PRICES: ReadonlyArray<CapabilityEntry> = [
  'cases:read',
  'cases:write',
  false,
  { permission: 'cases:write', approval: 'always' },
];

const match = fc.record(
  {
    issuer: fc.constantFrom(ISSUER, OTHER_ISSUER),
    sub: fc.constantFrom('s1', 's2'),
    email: fc.constantFrom(...EMAILS),
    domain: fc.constantFrom('acme.com', 'other.com'),
    claim: fc.record({ groups: fc.constantFrom('admin', 'dev') }, { requiredKeys: [] }),
  },
  { requiredKeys: [] },
);

const rule: fc.Arbitrary<Rule> = fc.oneof(
  fc.record({ match, role: fc.constantFrom('reader', 'editor', 'admin') }),
  fc.record({ match, deny: fc.constant(true) }),
);

const spec: fc.Arbitrary<PolicySpec> = fc
  .record({
    rules: fc.array(rule, { maxLength: 4 }),
    tools: fc.record(
      {
        get_case: fc.constantFrom(...PRICES),
        update_case: fc.constantFrom(...PRICES),
        close_case: fc.constantFrom(...PRICES),
      },
      { requiredKeys: [] },
    ),
  })
  .map(({ rules, tools }) => ({ roles: { ...ROLES, admin: ['*'] }, rules, servers: { cases: { tools } } }));

const identity: fc.Arbitrary<Identity> = fc.record({
  issuer: fc.constantFrom(ISSUER, OTHER_ISSUER, 'https://elsewhere.example'),
  sub: fc.constantFrom('s1', 's2', 's3'),
  email: fc.constantFrom(...EMAILS, 'A@ACME.COM', 'z@acme.com', 'z@nowhere.com'),
  emailVerified: fc.boolean(),
  claims: fc.record({ groups: fc.subarray(['admin', 'dev', 'ops']) }, { requiredKeys: [] }),
});

const LABELS = ['get_case', 'update_case', 'close_case'];
const RANK = { deny: 0, 'require-approval': 1, allow: 2 };

type Changes = { added: Array<AccessChange>; removed: Array<AccessChange> };

const changesOf = (result: AccessDiff): Changes => ({
  added: result.status === 'expanded' ? result.added : [],
  removed: result.status === 'expanded' || result.status === 'restricted' ? result.removed : [],
});

describe('diffPolicy, by property', () => {
  it('finds nothing between any policy and itself', async () => {
    await fc.assert(
      fc.asyncProperty(spec, async (any) => {
        const policy = await compiled(any, CONTRACTS);

        expect(diffPolicy(policy, policy).status).toBe('unchanged');
      }),
      { numRuns: 60 },
    );
  });

  it('sees what one direction adds as what the other removes', async () => {
    await fc.assert(
      fc.asyncProperty(spec, spec, async (a, b) => {
        const [before, after] = [await compiled(a, CONTRACTS), await compiled(b, CONTRACTS)];
        const forward = changesOf(diffPolicy(before, after));
        const backward = changesOf(diffPolicy(after, before));

        const flipped = backward.removed.map(
          (change) => `${change.label} ${change.after.effect} -> ${change.before.effect}`,
        );

        expect(moves(forward.added).toSorted()).toEqual(flipped.toSorted());
      }),
      { numRuns: 60 },
    );
  });

  it('reports a witness for every identity that gains access, and each witness reproduces its change', async () => {
    await fc.assert(
      fc.asyncProperty(spec, spec, fc.array(identity, { maxLength: 8 }), async (a, b, people) => {
        const [before, after] = [await compiled(a, CONTRACTS), await compiled(b, CONTRACTS)];
        const { added } = changesOf(diffPolicy(before, after));

        for (const change of added) {
          expect(before.decide(change.witness, 'cases', change.label).effect).toBe(change.before.effect);
          expect(after.decide(change.witness, 'cases', change.label).effect).toBe(change.after.effect);
        }

        for (const person of people) {
          for (const label of LABELS) {
            const [was, is] = [before.decide(person, 'cases', label), after.decide(person, 'cases', label)];

            if (RANK[is.effect] > RANK[was.effect]) {
              expect(moves(added)).toContain(`${label} ${was.effect} -> ${is.effect}`);
            }
          }
        }
      }),
      { numRuns: 80 },
    );
  });
});
