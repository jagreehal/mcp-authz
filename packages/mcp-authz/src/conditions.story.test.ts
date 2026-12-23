import { story } from 'executable-stories-vitest';
import { parseVerbatim, PARSED_OBJECT } from 'mcp-contract';
import { describe, expect, it } from 'vitest';
import { approvalApplies, argumentWitnesses, conditionHolds } from './conditions';
import type { Condition } from './conditions';
import { decisionAt } from './compile';
import { diffPolicy } from './diff';
import { runPolicyTests } from './policy-tests';
import { definePolicy } from './policy';
import type { CapabilityEntry, PolicySpec } from './policy';
import type { ApprovalRequest } from './tools';
import {
  compiled,
  connect,
  PERMISSIONS,
  proxyFixture,
  rpc,
  stubJwks,
  token,
  useProxyFixture,
} from './__tests__/proxy-fixture';

useProxyFixture();

/** Arguments `{ amount }`, with the amount's text kept exactly as written. */
const amount = (text: string) => PARSED_OBJECT.parse(parseVerbatim(`{"amount":${text}}`));

describe('approval only for the calls that need it', () => {
  it('asks a person about a call on a VIP case, and lets the others through', async ({ task }) => {
    story.init(task, { tags: ['approval', 'conditions'], covers: ['src/conditions.ts', 'src/proxy.ts'] });
    stubJwks();
    const asked: Array<ApprovalRequest> = [];

    story.given('update_case needs approval only when its id is one of the VIP cases');

    const { proxy } = await proxyFixture({
      permissions: {
        ...PERMISSIONS,
        update_case: {
          permission: 'cases:write',
          approval: { when: [{ argument: 'id', in: ['VIP-1', 'VIP-2'] }] },
        },
      },
      onApproval: (request) => {
        asked.push(request);

        return { approved: true, by: 'lead@acme.com' };
      },
    });

    const client = await connect(proxy, await token('alice@acme.com'));

    story.when('alice updates C1, then VIP-1');
    await client.callTool({ name: 'update_case', arguments: { id: 'C1' } });
    await client.callTool({ name: 'update_case', arguments: { id: 'VIP-1' } });
    await client.close();

    story.then('a person was asked about VIP-1 only');
    expect(asked.map((request) => request.arguments)).toEqual([{ id: 'VIP-1' }]);
  });

  it('asks when a condition cannot read its argument', () => {
    const over20 = [{ argument: 'amount', above: 20 }] as const;

    expect(approvalApplies(over20, { amount: 5 })).toBe(false);
    expect(approvalApplies(over20, { amount: 25 })).toBe(true);
    expect(approvalApplies(over20, {})).toBe(true);
    expect(approvalApplies(over20, { amount: 'lots' })).toBe(true);
  });

  it('asks about an amount written more precisely than a number can hold, and reads 20.0 as 20', ({
    task,
  }) => {
    story.init(task, { tags: ['approval', 'conditions', 'security'], covers: ['src/conditions.ts'] });
    const over20 = [{ argument: 'amount', above: 20 }] as const;

    story.then('20.000000000000001 asks a person; 20, 20.0 and 2e1 do not; 25 does');
    expect(approvalApplies(over20, amount('20.000000000000001'))).toBe(true);
    expect(approvalApplies(over20, amount('20'))).toBe(false);
    expect(approvalApplies(over20, amount('20.0'))).toBe(false);
    expect(approvalApplies(over20, amount('2e1'))).toBe(false);
    expect(approvalApplies(over20, amount('25'))).toBe(true);
    expect(approvalApplies([{ argument: 'amount', equals: 20 }], amount('20.000000000000001'))).toBe(true);
  });

  it('refuses a condition on a resource, which has no arguments to judge', () => {
    expect(() =>
      definePolicy({
        roles: { reader: ['cases:read'] },
        rules: [{ role: 'reader' }],
        servers: {
          cases: {
            resources: {
              all: { permission: 'cases:read', approval: { when: [{ argument: 'x', equals: 1 }] } },
            },
          },
        },
      }),
    ).toThrow("resources 'all' has approval conditions, but a resource read has no arguments");
  });
});

const policy = (update: CapabilityEntry): PolicySpec => ({
  roles: { lead: ['cases:read', 'cases:write'] },
  rules: [{ id: 'leads', match: { domain: 'acme.com' }, role: 'lead' }],
  servers: { cases: { tools: { get_case: 'cases:read', update_case: update } } },
});

describe('diff over approval conditions', () => {
  it('shows raising an approval threshold as new access, for the amounts that no longer need a person', async ({
    task,
  }) => {
    story.init(task, { tags: ['diff', 'conditions'], covers: ['src/diff.ts', 'src/conditions.ts'] });

    const before = await compiled(
      policy({
        permission: 'cases:write',
        approval: { when: [{ argument: 'amount', above: 20 }] },
      }),
    );

    const after = await compiled(
      policy({
        permission: 'cases:write',
        approval: { when: [{ argument: 'amount', above: 50 }] },
      }),
    );

    story.when('the threshold moves from 20 to 50');
    const diff = diffPolicy(before, after);

    story.then('the diff is an expansion, witnessed by an amount between them');
    expect(diff.status).toBe('expanded');

    const amounts =
      diff.status === 'expanded' ? diff.added.map((change) => Number(change.arguments?.['amount'])) : [];

    expect(amounts.length).toBeGreaterThan(0);
    expect(amounts.every((amount) => amount > 20 && amount <= 50)).toBe(true);
    expect(diffPolicy(after, before).status).toBe('restricted');
  });

  it('finds new access strictly between two thresholds less than one apart', async () => {
    // Approval above 0.4, then from 0.6 up: only amounts strictly between them change, such as 0.5.
    const before = await compiled(
      policy({
        permission: 'cases:write',
        approval: { when: [{ argument: 'amount', above: 0.4 }] },
      }),
    );

    const after = await compiled(
      policy({
        permission: 'cases:write',
        approval: {
          when: [
            { argument: 'amount', above: 0.6 },
            { argument: 'amount', equals: 0.6 },
          ],
        },
      }),
    );

    const diff = diffPolicy(before, after);

    const amounts =
      diff.status === 'expanded' ? diff.added.map((change) => Number(change.arguments?.['amount'])) : [];

    expect(diff.status).toBe('expanded');
    expect(amounts.length).toBeGreaterThan(0);
    expect(amounts.every((amount) => amount > 0.4 && amount < 0.6)).toBe(true);
  });

  it("shows moving from approval 'always' to conditions as new access, and a no-op as unchanged", async () => {
    const always = await compiled(policy({ permission: 'cases:write', approval: 'always' }));

    const vip = await compiled(
      policy({
        permission: 'cases:write',
        approval: { when: [{ argument: 'id', equals: 'VIP-1' }] },
      }),
    );

    expect(diffPolicy(always, vip).status).toBe('expanded');
    expect(diffPolicy(vip, always).status).toBe('restricted');
    expect(diffPolicy(vip, vip).status).toBe('unchanged');
  });

  it('keeps the conditions in the decision and the document', async () => {
    const vip = await compiled(
      policy({
        permission: 'cases:write',
        approval: { when: [{ argument: 'id', equals: 'VIP-1' }] },
      }),
    );

    expect(
      vip.decide(
        { issuer: 'https://login.acme.com', sub: 'a', email: 'a@acme.com', emailVerified: true, claims: {} },
        'cases',
        'update_case',
      ),
    ).toEqual({
      effect: 'require-approval',
      permission: 'cases:write',
      when: [{ argument: 'id', equals: 'VIP-1' }],
    });
    expect(vip.policy.document.servers['cases']?.tools['update_case']).toEqual({
      permission: 'cases:write',
      approval: { when: [{ argument: 'id', equals: 'VIP-1' }] },
    });
  });
});

const VIP_NEEDS_WRITE = {
  permission: 'cases:read',
  requires: [{ permission: 'cases:write', when: [{ argument: 'id', in: ['VIP-1'] }] }],
} as const;

const reader: PolicySpec = {
  roles: { reader: ['cases:read'], lead: ['cases:read', 'cases:write'] },
  rules: [
    { id: 'staff', match: { domain: 'acme.com' }, role: 'reader' },
    { id: 'alice', match: { email: 'alice@acme.com' }, role: 'lead' },
  ],
  servers: { cases: { tools: { get_case: VIP_NEEDS_WRITE } } },
};

const dana = {
  issuer: 'https://login.acme.com',
  sub: 'd',
  email: 'dana@acme.com',
  emailVerified: true,
  claims: {},
};

/** Defining the reader policy with these servers priced, to be called by an expectation. */
const priced = (servers: PolicySpec['servers']) => () => definePolicy({ ...reader, servers });

describe('a permission only some arguments need', () => {
  it('refuses a call whose arguments need a permission the caller lacks, and lets the rest through', async ({
    task,
  }) => {
    story.init(task, {
      tags: ['proxy', 'conditions', 'security'],
      covers: ['src/proxy.ts', 'src/prices.ts'],
    });
    stubJwks();
    story.given('get_case costs cases:read, and also cases:write when its id is VIP-1');

    const { proxy, forwarded } = await proxyFixture({
      permissions: { ...PERMISSIONS, get_case: VIP_NEEDS_WRITE },
    });

    const client = await connect(proxy, await token('dana@acme.com'));

    story.when('dana, who holds only cases:read, reads C1 and then VIP-1');
    const plain = await client.callTool({ name: 'get_case', arguments: { id: 'C1' } });

    story.then('C1 is read, VIP-1 is refused before it reaches the upstream, and the tool stays listed');
    expect(plain.isError).not.toBe(true);
    await expect(client.callTool({ name: 'get_case', arguments: { id: 'VIP-1' } })).rejects.toThrow(
      "the permission 'cases:write'",
    );
    expect(forwarded.some((body) => body.includes('VIP-1'))).toBe(false);
    expect((await client.listTools()).tools.map((tool) => tool.name)).toContain('get_case');
    await client.close();

    story.and('alice, who holds cases:write, reads VIP-1');
    const lead = await connect(proxy, await token('alice@acme.com'));

    expect((await lead.callTool({ name: 'get_case', arguments: { id: 'VIP-1' } })).isError).not.toBe(true);
    await lead.close();
  });

  it('holds a completion to every requirement of its prompt, since it carries no call to judge', async ({
    task,
  }) => {
    story.init(task, { tags: ['proxy', 'conditions', 'security'], covers: ['src/proxy.ts'] });
    stubJwks();
    story.given('the triage prompt costs cases:read, and also cases:write when its case is VIP-1');

    const { proxy, upstreamCalls } = await proxyFixture({
      permissions: {
        ...PERMISSIONS,
        'prompt:triage': {
          permission: 'cases:read',
          requires: [{ permission: 'cases:write', when: [{ argument: 'case', equals: 'VIP-1' }] }],
        },
      },
    });

    const completion = {
      ref: { type: 'ref/prompt', name: 'triage' },
      argument: { name: 'case', value: 'C' },
    };

    story.when('dana, who holds only cases:read, asks to complete one of its arguments');
    const refused = await proxy(await rpc('completion/complete', completion));

    story.then('the completion handler never runs for her, and runs for alice, who holds cases:write');
    expect(refused.status).toBe(403);
    expect(upstreamCalls()).toBe(0);

    const forwarded = await proxy(await rpc('completion/complete', completion, { who: 'alice@acme.com' }));

    expect(forwarded.status).not.toBe(403);
    expect(upstreamCalls()).toBeGreaterThan(0);
  });

  it('judges null as an argument left out, and sees past a threshold too large to step over', () => {
    const eu: Condition = { argument: 'region', equals: 'EU' };

    expect(conditionHolds(eu, { region: null })).toBe(true);
    expect(conditionHolds({ argument: 'region', in: ['EU'] }, { region: null })).toBe(true);
    expect(conditionHolds(eu, { region: 'US' })).toBe(false);
    // A name every object inherits is still an argument left out.
    expect(conditionHolds({ argument: 'toString', equals: 'restricted' }, {})).toBe(true);
    expect(conditionHolds({ argument: 'constructor', in: ['restricted'] }, {})).toBe(true);

    const above: Condition = { argument: 'amount', above: 1e20 };
    const below: Condition = { argument: 'amount', below: 1e20 };
    const witnesses = argumentWitnesses([above]);

    const huge = argumentWitnesses([
      above,
      { argument: 'amount', above: 1e308 },
      { argument: 'amount', below: 1.6e308 },
    ]);

    expect(huge.map((witness) => witness.amount)).toContain(1.3e308);

    // Only a number past the threshold meets one and not the other.
    expect(
      witnesses.some((witness) => conditionHolds(above, witness) && !conditionHolds(below, witness)),
    ).toBe(true);
    expect(
      witnesses.some((witness) => conditionHolds(below, witness) && !conditionHolds(above, witness)),
    ).toBe(true);
    expect(argumentWitnesses([{ argument: 'amount', above: 20 }]).map((witness) => witness.amount)).toEqual([
      undefined,
      19,
      20,
      21,
      'mcp-authz:other',
    ]);
  });

  it('decides per call, and names what the caller lacks', async () => {
    const policy = await compiled(reader);
    const decided = policy.decide(dana, 'cases', 'get_case');

    expect(decided).toEqual({ effect: 'allow', permission: 'cases:read', missing: VIP_NEEDS_WRITE.requires });
    expect(decisionAt(decided, { id: 'C1' })).toEqual({ effect: 'allow', permission: 'cases:read' });
    expect(decisionAt(decided, { id: 'VIP-1' })).toEqual({
      effect: 'deny',
      reason: 'no-permission',
      permission: 'cases:write',
    });
    // An argument the condition cannot read is held to the stricter rule.
    expect(decisionAt(decided, {}).effect).toBe('deny');
    expect(policy.decide({ ...dana, email: 'alice@acme.com' }, 'cases', 'get_case')).toEqual({
      effect: 'allow',
      permission: 'cases:read',
    });
    expect(policy.matrix().find((row) => row.role === 'reader')?.missing).toEqual(['cases:write']);
    expect(policy.policy.document.servers['cases']?.tools['get_case']).toEqual(VIP_NEEDS_WRITE);
    expect(
      runPolicyTests(policy, [
        { name: 'vip', identity: dana, arguments: { id: 'VIP-1' }, expect: { 'cases/get_case': 'deny' } },
        { name: 'plain', identity: dana, arguments: { id: 'C1' }, expect: { 'cases/get_case': 'allow' } },
      ]).flatMap((result) => result.failures),
    ).toEqual([]);
  });

  it('shows dropping a requirement as new access, for the arguments it covered', async ({ task }) => {
    story.init(task, { tags: ['diff', 'conditions'], covers: ['src/diff.ts', 'src/compile.ts'] });

    const before = await compiled(reader);
    const after = await compiled({ ...reader, servers: { cases: { tools: { get_case: 'cases:read' } } } });

    story.when('get_case stops asking for cases:write on VIP-1');
    const diff = diffPolicy(before, after);

    story.then('readers gain the calls it covered, and adding it back only narrows');
    expect(diff.status).toBe('expanded');
    expect(
      diff.status === 'expanded'
        ? diff.added.map((change) => [change.before.effect, change.after.effect])
        : [],
    ).toEqual([['deny', 'allow']]);
    expect(diffPolicy(after, before).status).toBe('restricted');
    expect(diffPolicy(before, before).status).toBe('unchanged');
  });

  it('refuses a requirement on a read, a wildcard, and a permission nobody can hold', () => {
    const requires = VIP_NEEDS_WRITE.requires;

    expect(priced({ cases: { resources: { all: VIP_NEEDS_WRITE } } })).toThrow(
      "resources 'all' has 'requires', but a read has no arguments",
    );
    expect(
      priced({
        cases: {
          tools: { get_case: { permission: 'cases:read', requires: [{ ...requires[0], permission: '*' }] } },
        },
      }),
    ).toThrow("must name a permission, not '*'");
    expect(
      priced({
        cases: {
          tools: {
            get_case: {
              permission: 'cases:read',
              requires: [{ ...requires[0], permission: 'cases:delete' }],
            },
          },
        },
      }),
    ).toThrow("requires 'cases:delete'");
  });
});
