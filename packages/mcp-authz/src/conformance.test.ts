import { readFileSync } from 'node:fs';
import { Client } from '@modelcontextprotocol/client';
import { InMemoryTransport } from '@modelcontextprotocol/server';
import { describe, expect, it } from 'vitest';
import { compile, compileOrThrow } from './compile';
import { diffPolicy } from './diff';
import type { AccessChange } from './diff';
import { definePolicy } from './policy';
import type { Policy, PolicySpec } from './policy';
import { emitDecision } from './decision';
import type { AuthorizationDecisionEvent } from './decision';
import { classifyScopedRequest } from './routing';
import { scopesForCapability, scopesFromMcpHeaders } from './scopes';
import { authz } from './tools';
import type { AuditEvent } from './tools';
import { changedFields, definitionOf } from 'mcp-contract';
import { z } from 'zod';

const identitySchema = z.object({
  issuer: z.string(),
  sub: z.string(),
  email: z.string().optional(),
  emailVerified: z.boolean(),
  client: z.string().optional(),
  domain: z.string().optional(),
  claims: z.record(z.string(), z.json()),
});

const matchSchema = z.object({
  issuer: z.string().optional(),
  sub: z.string().optional(),
  client: z.string().optional(),
  email: z.string().optional(),
  domain: z.string().optional(),
  claim: z.record(z.string(), z.string()).optional(),
});

const policySchema = z.object({
  version: z.literal(1).optional(),
  permissions: z.array(z.string()).optional(),
  roles: z.record(z.string(), z.array(z.string())),
  rules: z.array(
    z.object({
      id: z.string().optional(),
      match: matchSchema.optional(),
      role: z.union([z.string(), z.array(z.string())]).optional(),
      deny: z.boolean().optional(),
    }),
  ),
  boundaries: z
    .array(z.object({ id: z.string().optional(), match: matchSchema, allow: z.array(z.string()) }))
    .optional(),
});

const decisionFixtures = z.object({
  policy: policySchema,
  cases: z.array(
    z.object({
      name: z.string(),
      identity: identitySchema,
      expected: z.object({
        roles: z.array(z.string()),
        permissions: z.array(z.string()),
        can: z.array(z.string()),
        cannot: z.array(z.string()),
      }),
    }),
  ),
});

const matchedSchema = z.object({ index: z.number(), roles: z.array(z.string()), deny: z.boolean() });

const explanationFixtures = z.object({
  policy: policySchema,
  cases: z.array(
    z.object({
      name: z.string(),
      identity: identitySchema,
      expected: z.object({
        matched: z.array(matchedSchema),
        deniedBy: z.number().nullable(),
        roles: z.array(z.string()),
        permissions: z.array(z.string()),
      }),
    }),
  ),
});

const matchingFixtures = z.object({
  policy: policySchema,
  cases: z.array(
    z.object({
      name: z.string(),
      identity: identitySchema,
      expected: z.object({ matched: z.array(z.string()), roles: z.array(z.string()) }),
    }),
  ),
});

const compileFixtures = z.object({
  cases: z.array(
    z.object({
      name: z.string(),
      // Shapes definePolicy and compile check themselves, typed so they reach those checks as config would.
      policy: z.custom<PolicySpec>(),
      contracts: z.record(z.string(), z.record(z.string(), z.record(z.string(), z.json()))),
      expected: z.object({
        ok: z.boolean(),
        diagnostics: z.array(z.string()),
        decisions: z
          .array(
            z.object({
              identity: identitySchema,
              server: z.string(),
              label: z.string(),
              decision: z.record(z.string(), z.unknown()),
            }),
          )
          .optional(),
        provenance: z.json().optional(),
      }),
    }),
  ),
});

const diffFixtures = z.object({
  contracts: z.record(z.string(), z.record(z.string(), z.record(z.string(), z.json()))),
  before: z.custom<PolicySpec>(),
  cases: z.array(
    z.object({
      name: z.string(),
      after: z.custom<PolicySpec>(),
      expected: z.object({
        status: z.string(),
        classes: z.number(),
        added: z.array(z.string()),
        removed: z.array(z.string()),
      }),
    }),
  ),
});

const validationFixtures = z.object({
  // Deliberately malformed policies, typed as a spec so they reach definePolicy's runtime checks the way untyped config would.
  cases: z.array(z.object({ name: z.string(), policy: z.custom<PolicySpec>(), errorIncludes: z.string() })),
});

const eventFixtures = z.object({
  audit: z.object({
    type: z.string(),
    keys: z.array(z.string()),
    required: z.array(z.string()),
    kinds: z.array(z.string()),
    phases: z.array(z.string()),
  }),
  decision: z.object({ type: z.string(), keys: z.array(z.string()), required: z.array(z.string()) }),
});

/** Keys carried with an undefined value are absent once serialised. */
const wireKeys = (event: AuditEvent | AuthorizationDecisionEvent): Array<string> =>
  Object.entries(event)
    .filter(([, value]) => value !== undefined)
    .map(([key]) => key);

const scopeFixtures = z.object({
  baseline: z.string(),
  map: z.record(z.string(), z.union([z.string(), z.array(z.string())])),
  cases: z.array(
    z.object({
      name: z.string(),
      method: z.string(),
      capabilityName: z.string().optional(),
      headerName: z.string().optional(),
      expected: z.array(z.string()),
    }),
  ),
});

const routingFixtures = z.object({
  cases: z.array(
    z.object({
      name: z.string(),
      headers: z.record(z.string(), z.string()),
      body: z.json(),
      expected: z.discriminatedUnion('kind', [
        z.object({ kind: z.literal('modern'), method: z.string(), name: z.string().optional() }),
        z.object({ kind: z.literal('reject'), code: z.number() }),
        z.object({ kind: z.literal('legacy') }),
      ]),
    }),
  ),
});

const definitionFixtures = z.object({
  cases: z.array(
    z.object({
      name: z.string(),
      recorded: z.record(z.string(), z.json()),
      live: z.record(z.string(), z.json()),
      expected: z.array(z.string()),
    }),
  ),
});

const fixture = <S extends z.ZodType>(path: string, schema: S): z.infer<S> =>
  schema.parse(JSON.parse(readFileSync(new URL(`../../../conformance/v2/${path}`, import.meta.url), 'utf8')));

describe('the cross-language policy contract', () => {
  const decisions = fixture('policy/decisions.json', decisionFixtures);
  const validation = fixture('policy/validation.json', validationFixtures);

  it.each(decisions.cases)('$name', ({ identity, expected }) => {
    const policy: Policy<string> = definePolicy(decisions.policy);
    const principal = policy(identity);

    expect(principal.roles).toEqual(expected.roles);
    expect(principal.permissions).toEqual(expected.permissions);

    for (const permission of expected.can) {
      expect(principal.can(permission)).toBe(true);
    }

    for (const permission of expected.cannot) {
      expect(principal.can(permission)).toBe(false);
    }
  });

  const explanations = fixture('policy/explanations.json', explanationFixtures);

  it.each(explanations.cases)('explains: $name', ({ identity, expected }) => {
    const policy: Policy<string> = definePolicy(explanations.policy);
    const { principal, matched, deniedBy } = policy.explain(identity);

    expect(matched.map((rule) => ({ index: rule.index, roles: rule.roles, deny: rule.deny }))).toEqual(
      expected.matched,
    );
    expect(deniedBy?.index ?? null).toEqual(expected.deniedBy);

    // An index that does not point at the rule it claims is worse than no index.
    for (const rule of matched) {
      expect(rule.match).toEqual(explanations.policy.rules[rule.index]?.match ?? {});
    }

    // The explanation and the decision are the same answer, reached twice.
    expect(principal.roles).toEqual(expected.roles);
    expect(principal.permissions).toEqual(expected.permissions);
    expect(policy(identity).permissions).toEqual(principal.permissions);
  });

  it.each(validation.cases)('rejects $name', ({ policy, errorIncludes }) => {
    expect(() => definePolicy(policy)).toThrow(errorIncludes);
  });

  const matching = fixture('policy/matching.json', matchingFixtures);

  it.each(matching.cases)('matches: $name', ({ identity, expected }) => {
    const { matched, principal } = definePolicy(matching.policy).explain(identity);

    expect(matched.map((rule) => rule.id)).toEqual(expected.matched);
    expect(principal.roles).toEqual(expected.roles);
  });
});

describe('the cross-language compile contract', () => {
  const compiled = fixture('compile/compile.json', compileFixtures);

  it.each(compiled.cases)('$name', async ({ policy, contracts, expected }) => {
    const result = await compile({ policy: definePolicy(policy), contracts });

    expect(result.ok).toBe(expected.ok);
    expect([...new Set(result.diagnostics.map((diagnostic) => diagnostic.code))].toSorted()).toEqual(
      expected.diagnostics,
    );

    if (!result.ok) {
      return;
    }

    expect(result.value.provenance).toEqual(expected.provenance);

    for (const { identity, server, label, decision } of expected.decisions ?? []) {
      expect(result.value.decide(identity, server, label)).toEqual(decision);
    }
  });
});

/** Each change as the fixture writes it. */
function moves(changes: ReadonlyArray<AccessChange>): Array<string> {
  return changes.map((c) => `${c.server}/${c.label} ${c.before.effect} -> ${c.after.effect}`).toSorted();
}

describe('the cross-language diff contract', () => {
  const { contracts, before, cases } = fixture('diff/diff.json', diffFixtures);

  it.each(cases)('$name', async ({ after, expected }) => {
    const result = diffPolicy(
      await compileOrThrow({ policy: definePolicy(before), contracts }),
      await compileOrThrow({ policy: definePolicy(after), contracts }),
    );

    expect({
      status: result.status,
      classes: result.classes,
      added: result.status === 'expanded' ? moves(result.added) : [],
      removed: result.status === 'expanded' || result.status === 'restricted' ? moves(result.removed) : [],
    }).toEqual(expected);
  });
});

describe('the cross-language scope contract', () => {
  const scopes = fixture('protocol/scopes.json', scopeFixtures);

  it.each(scopes.cases)('$name', ({ method, capabilityName, headerName, expected }) => {
    if (headerName !== undefined) {
      const request = new Request('https://mcp.example/mcp', {
        headers: { 'Mcp-Method': method, 'Mcp-Name': headerName },
      });

      expect(scopesFromMcpHeaders(request, scopes.map, scopes.baseline)).toEqual(expected);

      return;
    }

    expect(scopesForCapability({ method, name: capabilityName }, scopes.map, scopes.baseline)).toEqual(
      expected,
    );
  });
});

describe('the cross-language trusted-routing contract', () => {
  const routing = fixture('protocol/routing.json', routingFixtures);

  it.each(routing.cases)('$name', ({ headers, body, expected }) => {
    const request = new Request('https://mcp.example/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...headers },
      body: JSON.stringify(body),
    });

    const route = classifyScopedRequest(request, body);

    expect(route.kind).toBe(expected.kind);

    if (route.kind === 'modern' && expected.kind === 'modern') {
      expect(route.method).toBe(expected.method);
      expect(route.name).toBe(expected.name);
    }

    if (route.kind === 'reject' && expected.kind === 'reject') {
      expect(route.code).toBe(expected.code);
    }
  });
});

describe('the cross-language event contract', () => {
  const events = fixture('audit/events.json', eventFixtures);

  it('emits the audit record both packages agreed on', async () => {
    const seen: Array<AuditEvent> = [];

    const { tool, server } = authz(
      definePolicy({
        roles: { reader: ['cases:read'] },
        rules: [{ match: { domain: 'acme.com' }, role: 'reader' }],
      }),
    );

    const createServer = server(
      [
        tool(
          'read_case',
          {
            permission: 'cases:read',
            inputSchema: z.object({ id: z.string() }),
            audit: ({ id }) => `case:${id}`,
          },
          async () => ({ content: [{ type: 'text' as const, text: 'read' }] }),
        ),
      ],
      { name: 'conformance', version: '1.0.0', onAudit: (event) => void seen.push(event) },
    );

    const built = createServer({
      issuer: 'https://auth.example.com',
      sub: 'user-1',
      email: 'reader@acme.com',
      roles: ['reader'],
      permissions: ['cases:read'],
      can: () => true,
    });

    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await built.connect(serverTransport);
    const client = new Client({ name: 'conformance', version: '1.0.0' });
    await client.connect(clientTransport);
    await client.callTool({ name: 'read_case', arguments: { id: 'C1' } });
    await client.close();

    const success = seen.at(-1)!;
    expect(success.type).toBe(events.audit.type);
    expect(wireKeys(success)).toEqual(expect.arrayContaining(events.audit.required));
    expect(wireKeys(success).filter((key) => !events.audit.keys.includes(key))).toEqual([]);
    expect(events.audit.kinds).toContain(success.kind);

    for (const event of seen) {
      expect(events.audit.phases).toContain(event.phase);
    }

    // One call, two events, one id — which is what a dashboard joins them on.
    expect(new Set(seen.map((event) => event.callId)).size).toBe(1);
    expect(success.callId).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('emits the decision record both packages agreed on', async () => {
    const decisions: Array<AuthorizationDecisionEvent> = [];
    await emitDecision(
      (event) => void decisions.push(event),
      {
        issuer: 'https://auth.example.com',
        sub: 'user-1',
        email: 'reader@acme.com',
        roles: ['reader'],
        permissions: ['cases:read'],
        can: () => true,
      },
      { decision: 'deny', reason: 'not_permitted' },
    );

    const decision = decisions[0]!;
    expect(decision.type).toBe(events.decision.type);
    expect(wireKeys(decision)).toEqual(expect.arrayContaining(events.decision.required));
    expect(wireKeys(decision).filter((key) => !events.decision.keys.includes(key))).toEqual([]);
  });
});

describe('definition drift fixtures', () => {
  const fixtures = fixture('definitions.json', definitionFixtures);

  it.each(fixtures.cases)('$name', ({ recorded, live, expected }) => {
    expect(changedFields(definitionOf(recorded), definitionOf(live))).toEqual(expected);
  });
});
