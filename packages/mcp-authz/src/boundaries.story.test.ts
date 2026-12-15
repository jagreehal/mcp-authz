import { story } from 'executable-stories-vitest';
import { describe, expect, it } from 'vitest';
import { diffPolicy } from './diff';
import type { Identity } from './identity';
import { definePolicy } from './policy';
import type { PolicySpec } from './policy';
import {
  compiled,
  ISSUER as FIXTURE_ISSUER,
  PROXY,
  stubJwks,
  token,
  useProxyFixture,
} from './__tests__/proxy-fixture';
import { identityFromAuth, jwksVerifier } from './verifier';

useProxyFixture();

const ISSUER = 'https://login.acme.com';

const BASE: PolicySpec = {
  permissions: ['cases:read', 'cases:write'],
  roles: { lead: ['cases:read', 'cases:write'], admin: ['*'] },
  rules: [
    { id: 'leads', match: { domain: 'acme.com' }, role: 'lead' },
    { id: 'root', match: { email: 'root@ops.example.com' }, role: 'admin' },
  ],
  servers: {
    cases: { tools: { search_cases: 'cases:read', get_case: 'cases:read', update_case: 'cases:write' } },
  },
};

const READ_ONLY_AGENT = { id: 'triage-bot', match: { client: 'triage-bot' }, allow: ['cases:read'] };

function caller(email: string, client?: string): Identity {
  const identity: Identity = { issuer: ISSUER, sub: email, email, emailVerified: true, claims: {} };

  if (client !== undefined) {
    identity.client = client;
  }

  return identity;
}

describe('a boundary caps what an agent can do for anyone', () => {
  it('lets a lead write directly, but only read through the triage agent', async ({ task }) => {
    story.init(task, { tags: ['boundaries'], covers: ['src/policy.ts', 'src/compile.ts'] });
    const policy = await compiled({ ...BASE, boundaries: [READ_ONLY_AGENT] });

    story.when('a lead updates a case directly, and then through triage-bot');
    const direct = policy.decide(caller('lead@acme.com'), 'cases', 'update_case');
    const viaAgent = policy.decide(caller('lead@acme.com', 'triage-bot'), 'cases', 'update_case');

    story.then('the direct call is allowed; the agent call is outside its boundary, which is named');
    expect(direct.effect).toBe('allow');
    expect(viaAgent).toEqual({
      effect: 'deny',
      reason: 'outside-boundary',
      permission: 'cases:write',
      boundary: 'triage-bot',
    });
    expect(policy.decide(caller('lead@acme.com', 'triage-bot'), 'cases', 'get_case').effect).toBe('allow');
  });

  it('caps a wildcard grant to what the boundary allows', async () => {
    const policy = await compiled({ ...BASE, boundaries: [READ_ONLY_AGENT] });

    expect(policy.policy(caller('root@ops.example.com', 'triage-bot')).permissions).toEqual(['cases:read']);
    expect(policy.policy(caller('root@ops.example.com')).permissions).toEqual(['*']);
  });

  it('applies every boundary that matches, and never grants', async () => {
    const policy = await compiled({
      ...BASE,
      boundaries: [READ_ONLY_AGENT, { id: 'nobody-from-there', match: { domain: 'acme.com' }, allow: [] }],
    });

    expect(policy.policy(caller('lead@acme.com', 'triage-bot')).permissions).toEqual([]);
    expect(policy.policy(caller('stranger@else.com', 'triage-bot')).permissions).toEqual([]);
  });

  it('says in explain which boundaries capped the grant', async () => {
    const { policy } = await compiled({ ...BASE, boundaries: [READ_ONLY_AGENT] });

    expect(policy.explain(caller('lead@acme.com', 'triage-bot')).boundedBy).toEqual([
      { id: 'triage-bot', index: 0, allow: ['cases:read'] },
    ]);
  });

  it('refuses a boundary allowing a permission nobody can hold', () => {
    expect(() =>
      definePolicy({ ...BASE, boundaries: [{ match: { client: 'x' }, allow: ['cases:delete'] }] }),
    ).toThrow("Policy boundary 0 allows 'cases:delete', but it is absent from the permission catalogue.");
  });

  it('shows dropping a boundary as new access, for the agent it capped', async ({ task }) => {
    story.init(task, { tags: ['boundaries', 'diff'], covers: ['src/diff.ts'] });
    const bounded = await compiled({ ...BASE, boundaries: [READ_ONLY_AGENT] });
    const open = await compiled(BASE);

    story.when('the triage-bot boundary is removed');
    const diff = diffPolicy(bounded, open);

    story.then('the diff is an expansion, witnessed by an identity acting through triage-bot');
    expect(diff.status).toBe('expanded');
    expect(
      diff.status === 'expanded' && diff.added.every((change) => change.witness.client === 'triage-bot'),
    ).toBe(true);
    expect(diffPolicy(open, bounded).status).toBe('restricted');
  });

  it('keeps the digest of a policy without boundaries', () => {
    expect('boundaries' in definePolicy(BASE).document).toBe(false);
  });

  it('reads the client from a token only when its issuer is trusted to vouch for it', async ({ task }) => {
    story.init(task, { tags: ['boundaries'], covers: ['src/verifier.ts'] });
    stubJwks();
    const options = { issuer: FIXTURE_ISSUER, jwksUri: `${FIXTURE_ISSUER}/jwks`, resource: PROXY };
    const bearer = await token('lead@acme.com');

    story.when('the same token, carrying client_id claude, is verified with and without trustClientId');
    const untrusted = identityFromAuth(await jwksVerifier(options).verifyAccessToken(bearer));

    const trusted = identityFromAuth(
      await jwksVerifier({ ...options, trustClientId: true }).verifyAccessToken(bearer),
    );

    story.then('only the trusted verifier sets the client a boundary can key on');
    expect(untrusted.client).toBeUndefined();
    expect(trusted.client).toBe('claude');
  });
});
