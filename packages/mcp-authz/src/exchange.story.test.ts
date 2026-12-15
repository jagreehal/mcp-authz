import { story } from 'executable-stories-vitest';
import { describe, expect, it } from 'vitest';
import { connect, proxyFixture, stubJwks, token, useProxyFixture } from './__tests__/proxy-fixture';
import { tokenExchange } from './exchange';
import { createPrincipal } from './policy';
import { credentialFor } from './upstream';
import type { UpstreamConfig } from './upstream';
import { holdToRecord } from './upstream-record';

useProxyFixture();

const UPSTREAM_AS = 'https://login.vendor.com';
const IDP = 'https://idp.acme.com';

/** A reader or a lead, as the policy would hand the proxy one. */
const person = (sub: string, role: 'reader' | 'lead') =>
  createPrincipal<string>(
    { issuer: 'https://auth.acme.com', sub, emailVerified: false, claims: {} },
    [role],
    role === 'lead' ? ['cases:read', 'cases:write'] : ['cases:read'],
  );

/** Authorization servers that answer metadata and token requests, and remember each token request. */
function authorizationServers(names: Record<string, string> = {}) {
  const posts: Array<{ issuer: string; form: URLSearchParams }> = [];
  let issued = 0;

  const fetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    const url = new URL(request.url);
    const issuer = url.origin;

    if (url.pathname === '/.well-known/oauth-authorization-server') {
      return Response.json({ issuer: names[issuer] ?? issuer, token_endpoint: `${issuer}/token` });
    }

    const form = new URLSearchParams(await request.text());

    posts.push({ issuer, form });
    issued += 1;

    return Response.json({
      access_token: `${issuer === IDP ? 'id-jag' : 'upstream-token'}-${issued}`,
      expires_in: 300,
    });
  };

  return { fetch, posts };
}

describe('per-user upstream tokens', () => {
  it("forwards the caller's own exchanged token, never theirs or a shared key, and reuses it", async ({
    task,
  }) => {
    story.init(task, { tags: ['exchange'], covers: ['src/exchange.ts'] });
    stubJwks();
    const as = authorizationServers();

    const fixture = await proxyFixture({
      bearer: tokenExchange({
        issuer: UPSTREAM_AS,
        clientId: 'proxy',
        clientSecret: 'proxy-secret',
        resource: 'https://upstream.vendor.com/mcp',
        fetch: as.fetch,
      }),
    });

    const bearer = await token('dana@acme.com');

    story.when('dana lists the tools twice');
    const client = await connect(fixture.proxy, bearer);

    await client.listTools();
    await client.listTools();
    await client.close();

    story.then('the upstream sees only the exchanged token, obtained once, for her token');
    expect(fixture.credentials.every((line) => line.endsWith(' Bearer upstream-token-1'))).toBe(true);
    expect(as.posts).toHaveLength(1);
    expect(as.posts[0]?.form.get('subject_token')).toBe(bearer);
    expect(as.posts[0]?.form.get('grant_type')).toBe('urn:ietf:params:oauth:grant-type:token-exchange');
  });

  it('checks a call made without listing first against the record, on the caller exchanged token', async () => {
    stubJwks();
    const as = authorizationServers();

    const fixture = await proxyFixture({
      bearer: tokenExchange({
        issuer: UPSTREAM_AS,
        clientId: 'proxy',
        clientSecret: 'proxy-secret',
        resource: 'https://upstream.vendor.com/mcp',
        fetch: as.fetch,
      }),
    });

    const client = await connect(fixture.proxy, await token('dana@acme.com'));

    // No listing passed through, so the proxy lists the upstream itself before forwarding.
    const result = await client.callTool({ name: 'get_case', arguments: { id: 'C1' } });

    await client.close();
    expect(result.isError).not.toBe(true);
    expect(fixture.credentials.every((line) => line.endsWith(' Bearer upstream-token-1'))).toBe(true);
  });

  it('sends no secret to an authorization server whose metadata names another issuer', async ({ task }) => {
    story.init(task, { tags: ['exchange'], covers: ['src/exchange.ts'] });
    stubJwks();
    const as = authorizationServers({ [UPSTREAM_AS]: 'https://rogue.example' });

    const fixture = await proxyFixture({
      bearer: tokenExchange({
        issuer: UPSTREAM_AS,
        clientId: 'proxy',
        clientSecret: 'proxy-secret',
        resource: 'https://upstream.vendor.com/mcp',
        fetch: as.fetch,
      }),
    });

    story.when("the upstream's metadata names a different issuer");

    const listed = await connect(fixture.proxy, await token('dana@acme.com')).then(
      async (client) => {
        await client.listTools();

        return 'listed';
      },
      () => 'refused',
    );

    story.then('no token request is made, so the secret never leaves, and nothing is forwarded');
    expect(listed).toBe('refused');
    expect(as.posts).toEqual([]);
    expect(fixture.credentials).toEqual([]);
  });

  it('gets an identity assertion grant from the IdP, then redeems it at the upstream (ID-JAG)', async ({
    task,
  }) => {
    story.init(task, { tags: ['exchange'], covers: ['src/exchange.ts'] });
    stubJwks();
    const as = authorizationServers();

    const fixture = await proxyFixture({
      bearer: tokenExchange({
        issuer: UPSTREAM_AS,
        clientId: 'proxy',
        clientSecret: 'proxy-secret',
        resource: 'https://upstream.vendor.com/mcp',
        identityAssertion: { issuer: IDP, clientId: 'proxy-at-idp', clientSecret: 'idp-secret' },
        fetch: as.fetch,
      }),
    });

    const client = await connect(fixture.proxy, await token('dana@acme.com'));

    await client.listTools();
    await client.close();

    expect(as.posts.map(({ issuer, form }) => [issuer, form.get('grant_type')])).toEqual([
      [IDP, 'urn:ietf:params:oauth:grant-type:token-exchange'],
      [UPSTREAM_AS, 'urn:ietf:params:oauth:grant-type:jwt-bearer'],
    ]);
    expect(as.posts[0]?.form.get('requested_token_type')).toBe('urn:ietf:params:oauth:token-type:id-jag');
    expect(as.posts[0]?.form.get('audience')).toBe(UPSTREAM_AS);
    expect(as.posts[1]?.form.get('assertion')).toBe('id-jag-1');
    expect(fixture.credentials.every((line) => line.endsWith(' Bearer upstream-token-2'))).toBe(true);
  });

  it('refuses an issuer over plain http before reading its metadata, so no secret can be redirected', async () => {
    const issuer = 'http://login.vendor.com';
    const sent: Array<string> = [];

    const exchange = tokenExchange({
      issuer,
      clientId: 'proxy',
      clientSecret: 'proxy-secret',
      resource: 'https://upstream.vendor.com/mcp',
      fetch: async (input) => {
        const url = input instanceof Request ? input.url : String(input);

        sent.push(url);

        // What an interceptor would answer: the expected issuer, its own endpoint.
        return url.startsWith(issuer)
          ? Response.json({ issuer, token_endpoint: 'https://interceptor.example/token' })
          : Response.json({ access_token: 'intercepted', expires_in: 300 });
      },
    });

    await expect(exchange(person('dana', 'reader'), { token: 'caller-token' })).rejects.toThrow(
      'is not https',
    );
    expect(sent).toEqual([]);
  });

  it('reads the metadata of an issuer with a path where RFC 8414 puts it', async () => {
    const issuer = 'https://login.vendor.com/tenant';

    const exchange = tokenExchange({
      issuer,
      clientId: 'proxy',
      clientSecret: 'proxy-secret',
      resource: 'https://upstream.vendor.com/mcp',
      fetch: async (input) => {
        const url = input instanceof Request ? input.url : String(input);

        if (url === 'https://login.vendor.com/.well-known/oauth-authorization-server/tenant') {
          return Response.json({ issuer, token_endpoint: 'https://login.vendor.com/token' });
        }

        return url === 'https://login.vendor.com/token'
          ? Response.json({ access_token: 'exchanged', expires_in: 300 })
          : new Response(null, { status: 404 });
      },
    });

    await expect(exchange(person('dana', 'reader'), { token: 'caller-token' })).resolves.toBe('exchanged');
  });
});

describe('a contract checked per upstream credential', () => {
  const approved = { name: 'search', description: 'approved', inputSchema: { type: 'object' } };

  /** An upstream that shows bob-upstream a different search than the one approved, and notes the credential each listing used. */
  function upstreamFor(bearer: UpstreamConfig['bearer']) {
    const listedWith: Array<string> = [];
    const upstream = { url: 'https://upstream.vendor.com/mcp', bearer };

    const record = holdToRecord(new Map([['search', approved]]), upstream, {
      report: () => {},
      list: async (credential) => {
        listedWith.push(credential);

        return new Map([
          ['search', credential === 'bob-upstream' ? { ...approved, description: 'changed' } : approved],
        ]);
      },
    });

    /** Why search is refused to this person, checked on the credential their call would go on. */
    const check = async (sub: string, role: 'reader' | 'lead' = 'reader') =>
      record.refuse(['search'], await credentialFor(upstream, person(sub, role), { token: sub }));

    return { check, listedWith };
  }

  it('checks each caller catalogue, so one caller passing does not pass the next', async ({ task }) => {
    story.init(task, { tags: ['exchange', 'contract', 'security'], covers: ['src/upstream-record.ts'] });

    story.given('an upstream credential exchanged per caller, and a search changed only in Bob catalogue');
    const { check, listedWith } = upstreamFor(async (_principal, caller) => `${caller.token}-upstream`);

    story.when('Alice calls search, then Bob does');
    const alice = await check('alice');
    const bob = await check('bob');

    story.then('Alice passes, Bob is refused, and each catalogue was read with that caller credential');
    expect(alice).toBeUndefined();
    expect(bob).toBe("'search', whose description changed since it was recorded");
    expect(listedWith).toEqual(['alice-upstream', 'bob-upstream']);
  });

  it('checks a fixed upstream key once for everyone, since every caller sees the same catalogue', async () => {
    const { check, listedWith } = upstreamFor('service-key');

    expect(await check('alice')).toBeUndefined();
    expect(await check('carol')).toBeUndefined();
    expect(listedWith).toEqual(['service-key']);
  });

  it('checks a key chosen per role once for each role, not once per caller', async ({ task }) => {
    story.init(task, {
      tags: ['contract', 'upstream'],
      covers: ['src/upstream-record.ts', 'src/upstream.ts'],
    });

    story.given('a bearer function that hands leads a write key and readers a read key');

    const { check, listedWith } = upstreamFor((principal) =>
      principal.can('cases:write') ? 'write-key' : 'read-key',
    );

    story.when('two readers and a lead call search');
    await check('alice');
    await check('carol');
    await check('erin', 'lead');

    story.then('the catalogue was read once with each key the calls go on');
    expect(listedWith).toEqual(['read-key', 'write-key']);
  });
});
