import { describe, expect, it } from 'vitest';
import { compile, isCompiled } from './compile';
import { compiled } from './__tests__/proxy-fixture';
import type { Contracts } from './compile';
import { definePolicy } from './policy';
import type { Identity, PolicySpec } from './policy';

const ISSUER = 'https://auth.acme.com';

const CONTRACT = {
  get_case: { name: 'get_case', description: 'Read one case', inputSchema: { type: 'object' } },
  update_case: { name: 'update_case', description: 'Change one case', inputSchema: { type: 'object' } },
  close_case: { name: 'close_case', description: 'Close a case', inputSchema: { type: 'object' } },
  'prompt:triage': { name: 'triage' },
  'resource:cases': { name: 'cases', uri: 'cases://all' },
  'resource:case': { name: 'case', uriTemplate: 'cases://case/{id}' },
  'server:instructions': { instructions: 'Search first.' },
};

const SPEC = {
  version: 1,
  roles: { reader: ['cases:read'], editor: ['cases:read', 'cases:write'] },
  rules: [
    { id: 'staff', match: { issuer: ISSUER, domain: 'acme.com' }, role: 'reader' },
    { id: 'alice', match: { issuer: ISSUER, email: 'alice@acme.com' }, role: 'editor' },
    { id: 'gone', match: { issuer: ISSUER, sub: 'gone' }, deny: true },
  ],
  servers: {
    cases: {
      tools: {
        get_case: 'cases:read',
        update_case: { permission: 'cases:write', approval: 'always' },
        close_case: false,
      },
      prompts: { triage: 'cases:read' },
      resources: { cases: 'cases:read', case: 'cases:read' },
    },
  },
} satisfies PolicySpec;

const person = (sub: string, email: string): Identity => ({
  issuer: ISSUER,
  sub,
  email,
  emailVerified: true,
  claims: {},
});

const ALICE = person('alice', 'alice@acme.com');
const DANA = person('dana', 'dana@acme.com');
const GONE = person('gone', 'gone@acme.com');
const EVE = person('eve', 'eve@elsewhere.com');

const CONTRACTS: Contracts = { cases: CONTRACT };

async function diagnosticsFor(spec: PolicySpec, contracts = CONTRACTS) {
  return (await compile({ policy: definePolicy(spec), contracts })).diagnostics.map((d) => d.code);
}

describe('compile', () => {
  it('decides each capability for each person, and says why not', async () => {
    const policy = await compiled(SPEC, CONTRACTS);

    expect(policy.decide(DANA, 'cases', 'get_case')).toEqual({ effect: 'allow', permission: 'cases:read' });
    expect(policy.decide(DANA, 'cases', 'update_case')).toEqual({
      effect: 'deny',
      reason: 'no-permission',
      permission: 'cases:write',
    });
    expect(policy.decide(ALICE, 'cases', 'update_case')).toEqual({
      effect: 'require-approval',
      permission: 'cases:write',
    });
    expect(policy.decide(ALICE, 'cases', 'close_case')).toEqual({ effect: 'deny', reason: 'disabled' });
    expect(policy.decide(GONE, 'cases', 'get_case')).toEqual({
      effect: 'deny',
      reason: 'denied-by-rule',
      permission: 'cases:read',
      rule: 'gone',
    });
    expect(policy.decide(EVE, 'cases', 'get_case').effect).toBe('deny');
    expect(policy.decide(ALICE, 'cases', 'no_such_tool')).toEqual({
      effect: 'deny',
      reason: 'unknown-capability',
    });
    expect(policy.decide(ALICE, 'elsewhere', 'get_case')).toEqual({
      effect: 'deny',
      reason: 'unknown-capability',
    });
  });

  it('keeps a resource template apart from a fixed URI', async () => {
    const { servers } = await compiled(SPEC, CONTRACTS);
    const capabilities = servers.get('cases')?.capabilities;

    expect(capabilities?.get('resource:case')).toMatchObject({
      kind: 'resource-template',
      uri: 'cases://case/{id}',
    });
    expect(capabilities?.get('resource:cases')).toMatchObject({ kind: 'resource', uri: 'cases://all' });
    expect(capabilities?.get('prompt:triage')).toMatchObject({ kind: 'prompt', name: 'triage' });
  });

  it('lists who reaches what, and what their tools cost in context', async () => {
    const policy = await compiled(SPEC, CONTRACTS);

    expect(policy.matrix()).toContainEqual({
      role: 'editor',
      server: 'cases',
      label: 'update_case',
      permission: 'cases:write',
      effect: 'require-approval',
    });
    expect(policy.matrix().some((row) => row.label === 'close_case')).toBe(false);

    const tokens = policy.tokens();

    expect(tokens.find((row) => row.role === 'reader')).toMatchObject({ server: 'cases', tools: 1 });
    expect(tokens.find((row) => row.role === 'editor')).toMatchObject({ server: 'cases', tools: 2 });
  });

  it('names the same inputs with the same bundle, and a change with a new one', async () => {
    const one = await compiled(SPEC, CONTRACTS);
    const two = await compiled(SPEC, CONTRACTS);

    expect(two.provenance).toEqual(one.provenance);
    expect(one.provenance.evaluator).toBe('mcp-authz-evaluator/2');

    const reworded = await compiled(SPEC, {
      cases: { ...CONTRACT, get_case: { ...CONTRACT.get_case, description: 'Read any case' } },
    });

    expect(reworded.provenance.policyDigest).toBe(one.provenance.policyDigest);
    expect(reworded.provenance.contractDigests.cases).not.toBe(one.provenance.contractDigests.cases);
    expect(reworded.provenance.bundleDigest).not.toBe(one.provenance.bundleDigest);
  });

  it('is frozen, so nothing can change what was compiled', async () => {
    const policy = await compiled(SPEC, CONTRACTS);
    const capability = policy.servers.get('cases')?.capabilities.get('get_case');

    expect(Object.isFrozen(policy)).toBe(true);
    expect(Object.isFrozen(capability)).toBe(true);
    expect(Object.isFrozen(capability?.definition)).toBe(true);
    expect('set' in (policy.servers.get('cases')?.capabilities ?? {})).toBe(false);
    expect(isCompiled(policy)).toBe(true);
    expect(isCompiled({ ...policy })).toBe(false);
  });

  it('reads a contract given as a Map too', async () => {
    const policy = await compiled(SPEC, { cases: new Map(Object.entries(CONTRACT)) });

    expect(policy.decide(DANA, 'cases', 'get_case').effect).toBe('allow');
  });

  it('reads a contract as the .schema.json mcp-contract wrote', async () => {
    const schema = {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      'x-mcp-contract-tools': CONTRACT,
    };

    const policy = await compiled(SPEC, { cases: schema });

    expect(policy.decide(DANA, 'cases', 'get_case').effect).toBe('allow');
    await expect(compiled(SPEC, { cases: { 'x-mcp-contract-tools': { get_case: 'yes' } } })).rejects.toThrow(
      'the record for "get_case" is not a definition',
    );
  });

  it('fails on a priced server without a contract, and a price the contract never recorded', async () => {
    expect(await diagnosticsFor(SPEC, {})).toContain('no-contract');

    const { 'prompt:triage': _triage, ...missing } = CONTRACT;

    await expect(compiled(SPEC, { cases: missing })).rejects.toThrow(
      "not-recorded  'prompt:triage' is priced, but the contract for 'cases' has no record of it",
    );
  });

  it('warns about what nobody can reach yet, a contract nobody prices, and a grant nobody needs', async () => {
    const codes = await diagnosticsFor(
      {
        ...SPEC,
        roles: { ...SPEC.roles, auditor: ['cases:audit'] },
        servers: { cases: { tools: { get_case: 'cases:read' } } },
      },
      { cases: CONTRACT, billing: {} },
    );

    expect(codes).toEqual(
      expect.arrayContaining(['unassigned', 'server-not-in-policy', 'unused-permission']),
    );
  });

  it('notes what a wildcard role reaches today', async () => {
    const result = await compile({
      policy: definePolicy({
        permissions: ['cases:read'],
        roles: { root: ['*'] },
        rules: [{ id: 'root', match: { issuer: ISSUER, sub: 'root' }, role: 'root' }],
        servers: { cases: { tools: { get_case: 'cases:read' } } },
      }),
      contracts: { cases: CONTRACT },
    });

    expect(result.diagnostics.find((d) => d.code === 'wildcard')?.message).toContain('cases/get_case');
  });

  it('warns on rules that trust any issuer', async () => {
    const codes = await diagnosticsFor({
      ...SPEC,
      rules: [
        { id: 'sub', match: { sub: 'alice' }, role: 'editor' },
        { id: 'mail', match: { email: 'dana@acme.com' }, role: 'reader' },
      ],
    });

    expect(codes).toEqual(expect.arrayContaining(['sub-without-issuer', 'email-without-issuer']));
  });

  it('warns when two templates may cover one URI, and fails a template with no variables', async () => {
    const overlapping = {
      ...SPEC,
      servers: { cases: { resources: { case: 'cases:read', everything: 'cases:read' } } },
    };

    expect(
      await diagnosticsFor(overlapping, {
        cases: { ...CONTRACT, 'resource:everything': { name: 'everything', uriTemplate: 'cases://{+rest}' } },
      }),
    ).toContain('templates-overlap');

    expect(
      await diagnosticsFor(overlapping, {
        cases: { ...CONTRACT, 'resource:everything': { name: 'everything', uriTemplate: 'cases://fixed' } },
      }),
    ).toContain('bad-template');
  });

  it('warns about a tool name a portal could not list', async () => {
    const long = 'x'.repeat(70);

    expect(
      await diagnosticsFor(
        { ...SPEC, servers: { cases: { tools: { [long]: 'cases:read' } } } },
        { cases: { [long]: { name: long } } },
      ),
    ).toContain('portal-name');
  });
});
