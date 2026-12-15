import { story } from 'executable-stories-vitest';
import { parseVerbatim, PARSED_OBJECT } from 'mcp-contract';
import { describe, expect, it } from 'vitest';
import { approvalApplies } from './conditions';
import { diffPolicy } from './diff';
import { definePolicy } from './policy';
import type { CapabilityEntry, PolicySpec } from './policy';
import type { ApprovalRequest } from './tools';
import {
  compiled,
  connect,
  PERMISSIONS,
  proxyFixture,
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
