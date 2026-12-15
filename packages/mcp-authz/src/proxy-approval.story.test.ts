import { story } from 'executable-stories-vitest';
import { describe, expect, it } from 'vitest';
import type { ApprovalRequest, AuditEvent } from './tools';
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

  it('refuses to boot when a capability needs a person and nobody can be asked', async () => {
    await expect(
      proxyFrom({
        permissions: { ...PERMISSIONS, update_case: { permission: 'cases:write', approval: 'always' } },
        definitions: recorded(),
      }),
    ).rejects.toThrow("MCP approval is not configured: on 'upstream', update_case require approval");
  });
});
