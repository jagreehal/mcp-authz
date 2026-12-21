import { story } from 'executable-stories-vitest';
import { describe, expect, it } from 'vitest';
import type { ApprovalRequest, ApprovalSink, AuditEvent } from './tools';
import {
  connect,
  PERMISSIONS,
  proxyFixture,
  proxyFrom,
  recorded,
  stubJwks,
  token,
  useProxyFixture,
} from './__tests__/proxy-fixture';

useProxyFixture();

describe('createMcpProxy approvals', () => {
  it('asks a person before forwarding a call priced with approval, and forwards it on a yes', async ({
    task,
  }) => {
    story.init(task, { tags: ['proxy', 'security'], covers: ['src/proxy.ts'] });
    stubJwks();
    story.given('update_case is priced cases:write, with approval always');

    const asked: Array<ApprovalRequest> = [];
    const events: Array<AuditEvent> = [];

    const { proxy } = await proxyFixture({
      permissions: { ...PERMISSIONS, update_case: { permission: 'cases:write', approval: 'always' } },
      onApproval: (request) => {
        asked.push(request);

        return { approved: true, by: 'lead@acme.com' };
      },
      onAudit: (event) => void events.push(event),
    });

    story.when('alice, who holds cases:write, calls it');

    const client = await connect(proxy, await token('alice@acme.com'));
    const result = await client.callTool({ name: 'update_case', arguments: { id: 'C1' } });

    story.then('a person was asked about this call, with its arguments, and the call went through');
    expect(asked).toEqual([
      expect.objectContaining({ name: 'update_case', permission: 'cases:write', arguments: { id: 'C1' } }),
    ]);
    expect(result.isError).not.toBe(true);
    expect(events.at(-1)).toMatchObject({ phase: 'success', approvedBy: 'lead@acme.com' });
    await client.close();
  });

  it('refuses a call a person said no to, and never forwards it', async ({ task }) => {
    story.init(task, { tags: ['proxy', 'security'], covers: ['src/proxy.ts'] });
    stubJwks();

    const events: Array<AuditEvent> = [];

    const { proxy, forwarded } = await proxyFixture({
      permissions: { ...PERMISSIONS, update_case: { permission: 'cases:write', approval: 'always' } },
      onApproval: () => ({ approved: false, by: 'lead@acme.com', reason: 'not during the freeze' }),
      onAudit: (event) => void events.push(event),
    });

    const client = await connect(proxy, await token('alice@acme.com'));

    await expect(client.callTool({ name: 'update_case', arguments: { id: 'C1' } })).rejects.toThrow(
      'update_case was not approved: not during the freeze',
    );
    expect(forwarded.some((body) => body.includes('"update_case"'))).toBe(false);
    expect(events.at(-1)).toMatchObject({ decision: 'deny', phase: 'refused', approvedBy: 'lead@acme.com' });
    await client.close();
  });

  it('tells the client whether a person said no, nobody answered, or the approver broke', async ({
    task,
  }) => {
    story.init(task, { tags: ['proxy', 'approval'], covers: ['src/tools.ts', 'src/proxy-approval.ts'] });
    stubJwks();

    const approvers = {
      approval_refused: () => ({ approved: false, by: 'lead@acme.com' }),
      approval_timeout: async () => new Promise<never>(() => {}),
      approval_unavailable: () => {
        throw new Error('slack is down');
      },
    };

    for (const [reason, onApproval] of Object.entries<ApprovalSink>(approvers)) {
      const { proxy } = await proxyFixture({
        permissions: { ...PERMISSIONS, update_case: { permission: 'cases:write', approval: 'always' } },
        onApproval,
        approvalTimeoutMs: 20,
      });

      const client = await connect(proxy, await token('alice@acme.com'));
      await expect(
        client.callTool({ name: 'update_case', arguments: { id: 'C1' } }),
        reason,
      ).rejects.toMatchObject({ data: { text: expect.stringContaining(`"data":{"reason":"${reason}"}`) } });
      await client.close();
    }
  });

  it('refuses to boot when a capability needs a person and nobody can be asked', async () => {
    await expect(
      proxyFrom({
        permissions: { ...PERMISSIONS, update_case: { permission: 'cases:write', approval: 'always' } },
        definitions: recorded(),
      }),
    ).rejects.toThrow("MCP approval is not configured: on 'upstream', update_case require approval");
  });
});
