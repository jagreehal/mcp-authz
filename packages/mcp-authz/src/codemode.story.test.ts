import { Client } from '@modelcontextprotocol/client';
import { InMemoryTransport, McpServer } from '@modelcontextprotocol/server';
import { runInNewContext } from 'node:vm';
import { story } from 'executable-stories-vitest';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { createPrincipal, definePermissions } from './policy';
import type { Principal } from './policy';
import { authz } from './tools';
import type { ApprovalRequest, AuditEvent } from './tools';

/**
 * Code mode hands the model one `execute` tool and lets it script the rest.
 * The danger is that permission to run a script becomes permission to call
 * everything the script can name. These stories pin down that it does not:
 * the script reaches tools through the caller's own gated server, so each call
 * it makes is checked, approved and audited as if the client had made it.
 */

const catalogue = definePermissions(['cases:read', 'cases:delete', 'payments:refund'] as const);

type Permission = 'cases:read' | 'cases:delete' | 'payments:refund';

const { tool, server } = authz(catalogue);

function build(audits: Array<AuditEvent>, approvals: Array<ApprovalRequest>) {
  return server(
    [
      tool('list_cases', { permission: 'cases:read' }, async () => ({
        content: [{ type: 'text', text: JSON.stringify(['C1', 'C2']) }],
      })),
      tool(
        'delete_case',
        {
          permission: 'cases:delete',
          inputSchema: z.object({ id: z.string() }),
          audit: ({ id }) => `case:${id}`,
        },
        async () => ({ content: [{ type: 'text', text: 'deleted' }] }),
      ),
      tool(
        'refund',
        {
          permission: 'payments:refund',
          inputSchema: z.object({ amount: z.number() }),
          approval: ({ amount }) => amount > 20,
        },
        async ({ amount }) => ({ content: [{ type: 'text', text: `refunded ${amount}` }] }),
      ),
    ],
    {
      name: 'cases',
      version: '1.0.0',
      onAudit: (event) => void audits.push(event),
      onApproval: (request) => {
        approvals.push(request);

        return { approved: false, by: 'lead@acme.com', reason: 'too much' };
      },
    },
  );
}

function principal(permissions: Array<Permission>): Principal<Permission> {
  return createPrincipal<Permission>(
    { issuer: 'https://auth.acme.com', sub: 'u1', email: 'dana@acme.com', emailVerified: true, claims: {} },
    ['custom'],
    permissions,
  );
}

async function connect(server: McpServer): Promise<Client> {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  const client = new Client({ name: 'code-mode', version: '1.0.0' });
  await client.connect(clientTransport);

  return client;
}

type Json = z.infer<typeof Json>;

const Json = z.json();

type Tools = Record<string, (args?: Record<string, string | number>) => Promise<string>>;

const Text = z.array(z.object({ text: z.string() }));

/**
 * The smallest code-mode layer: one `execute` tool whose script calls the
 * inner server's tools by name. `node:vm` is no sandbox; a real one
 * (QuickJS, a Worker) changes where the script runs, not what it can reach.
 */
async function codeMode(inner: McpServer): Promise<McpServer> {
  const client = await connect(inner);
  const { tools: listed } = await client.listTools();

  // A refused call comes back as its error text, as it would to any MCP client.
  const tools: Tools = Object.fromEntries(
    listed.map(({ name }) => [
      name,
      async (args = {}) =>
        Text.parse((await client.callTool({ name, arguments: args })).content)[0]?.text ?? '',
    ]),
  );

  const outer = new McpServer({ name: 'code-mode', version: '1.0.0' });
  outer.registerTool(
    'execute',
    {
      description: `Run JavaScript. Tools: ${Object.keys(tools).join(', ')}`,
      inputSchema: z.object({ code: z.string() }),
    },
    async ({ code }) => {
      const value = Json.parse(await runInNewContext(`(async () => {\n${code}\n})()`, { tools }));

      return { content: [{ type: 'text', text: JSON.stringify(value ?? null) }] };
    },
  );

  return outer;
}

async function execute(client: Client, code: string): Promise<Json> {
  const result = await client.callTool({ name: 'execute', arguments: { code } });

  return Json.parse(JSON.parse(Text.parse(result.content)[0]?.text ?? 'null'));
}

describe('Code mode over a gated server', () => {
  it('lets a script call only what its caller may, one check per call', async ({ task }) => {
    story.init(task, { tags: ['policy', 'code-mode'], covers: ['src/tools.ts'] });

    story.given('a reader whose code-mode layer wraps their own gated server');
    const audits: Array<AuditEvent> = [];
    const createServer = build(audits, []);
    const client = await connect(await codeMode(createServer(principal(['cases:read']))));

    story.when('the model writes a script that lists cases and deletes each one');

    const outcome = await execute(
      client,
      `const ids = JSON.parse(await tools.list_cases());
       const refused = [];
       for (const id of ids) {
         try { await tools.delete_case({ id }); } catch (error) { refused.push(error.message); }
       }
       return { ids, refused, names: Object.keys(tools) };`,
    );

    story.then('the script can name only list_cases, so no delete runs');
    story.note(
      'The script holds no handle to delete_case because the server built for this ' +
        'caller never registered it. Filtering type declarations would not be enough; ' +
        'leaving the tool off the server is.',
    );
    expect(outcome).toEqual({
      ids: ['C1', 'C2'],
      refused: [expect.stringContaining('not a function'), expect.stringContaining('not a function')],
      names: ['list_cases'],
    });

    story.and('the one call that ran is audited as the caller, not as the script');
    expect(audits.flatMap((event) => (event.phase === 'success' ? [[event.name, event.email]] : []))).toEqual(
      [['list_cases', 'dana@acme.com']],
    );

    await client.close();
  });

  it('audits every delete a script makes, each under its own call id', async ({ task }) => {
    story.init(task, { tags: ['audit', 'code-mode'], covers: ['src/tools.ts'] });

    story.given('a lead who may delete cases');
    const audits: Array<AuditEvent> = [];

    const client = await connect(
      await codeMode(build(audits, [])(principal(['cases:read', 'cases:delete']))),
    );

    story.when('one script deletes two cases');
    await execute(
      client,
      `for (const id of JSON.parse(await tools.list_cases())) await tools.delete_case({ id });`,
    );

    story.then('the audit trail has one record per delete, naming the case');
    const deletes = audits.filter((event) => event.name === 'delete_case' && event.phase === 'success');
    expect(deletes.map((event) => event.resource)).toEqual(['case:C1', 'case:C2']);
    expect(new Set(deletes.map((event) => event.callId)).size).toBe(2);

    await client.close();
  });

  it('asks a person mid-script, and a refusal stops the call', async ({ task }) => {
    story.init(task, { tags: ['approval', 'code-mode'], covers: ['src/tools.ts'] });

    story.given('refunds over 20 need a person, and the person says no');
    const audits: Array<AuditEvent> = [];
    const approvals: Array<ApprovalRequest> = [];
    const client = await connect(await codeMode(build(audits, approvals)(principal(['payments:refund']))));

    story.when('a script refunds 5 and then 50');

    const outcome = await execute(
      client,
      `const done = [await tools.refund({ amount: 5 })];
       done.push(await tools.refund({ amount: 50 }));
       return done;`,
    );

    story.then('the small refund runs unasked; the large one is put to a person and refused');
    story.note(
      'Approval is a server-side callback, so it needs nothing from the code-mode layer or the client.',
    );
    expect(approvals.map((request) => request.arguments)).toEqual([{ amount: 50 }]);
    expect(outcome).toEqual(['refunded 5', expect.stringContaining('too much')]);
    expect(audits.flatMap((event) => (event.phase === 'refused' ? [event.approvedBy] : []))).toEqual([
      'lead@acme.com',
    ]);

    await client.close();
  });
});
