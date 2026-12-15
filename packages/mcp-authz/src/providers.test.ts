import { describe, expect, it } from 'vitest';
import { providerLogin } from './login';
import { clerk, github, google, microsoft, okta } from './providers';
import type { Provider } from './providers';

/** Each provider's audience and expiry checks, against a stubbed provider. */

const PROXY = new URL('http://127.0.0.1:8500/mcp');

const urlOf = (input: string | URL | Request) => (input instanceof Request ? input.url : input.toString());

const stub = (answer: (url: string) => Response) => {
  const fetch: typeof globalThis.fetch = async (input) => answer(urlOf(input));

  return { fetch };
};

const verify = (provider: Provider, fetch: { fetch: typeof globalThis.fetch }) =>
  providerLogin(provider, { resourceServerUrl: PROXY }, fetch).tokenVerifier.verifyAccessToken('t');

const googleAnswering = (tokeninfo: Record<string, string>) =>
  stub((url) =>
    url.includes('tokeninfo')
      ? Response.json(tokeninfo)
      : Response.json({ sub: '1', email: 'dana@foo.com', email_verified: true }),
  );

type GithubEmail = { email: string; primary: boolean; verified: boolean };

/** GitHub's /user and /user/emails, with these addresses. */
const githubAnswering = (emails: Array<GithubEmail>) =>
  stub((url) => {
    if (url.endsWith('/user')) {
      return Response.json({ id: 7, login: 'dana' });
    }

    return Response.json(url.endsWith('/user/emails') ? emails : {});
  });

describe('audience checks against stubbed providers', () => {
  it('refuses a Google token issued to another client', async () => {
    const provider = google({ clientId: 'mcp-client' });
    await expect(verify(provider, googleAnswering({ aud: 'someone-else' }))).rejects.toThrow(
      'not issued for this server',
    );
    expect((await verify(provider, googleAnswering({ aud: 'mcp-client' }))).extra?.email).toBe(
      'dana@foo.com',
    );
  });

  it('refuses a GitHub token that belongs to another OAuth app', async () => {
    const provider = github({ clientId: 'mcp-client', clientSecret: 's' });
    await expect(
      verify(
        provider,
        stub(() => new Response(null, { status: 404 })),
      ),
    ).rejects.toThrow('not issued for this server');
  });

  it('authenticates to Okta introspection with Basic by default, in the body when asked', async () => {
    const sent: Array<{ authorization: string | null; body: string }> = [];

    const fetch: typeof globalThis.fetch = async (input, init) => {
      if (urlOf(input).endsWith('/introspect')) {
        sent.push({
          authorization: new Headers(init?.headers).get('authorization'),
          body: await new Response(init?.body).text(),
        });

        return Response.json({ active: true, token_type: 'Bearer', aud: [PROXY.href] });
      }

      return Response.json({ sub: '1', email: 'dana@foo.com', email_verified: true });
    };

    const record = { fetch };

    const options = {
      url: 'https://acme.okta.com',
      clientId: 'mcp client',
      clientSecret: 's:cret',
      resourceServerUrl: PROXY,
    };

    await verify(okta(options), record);
    await verify(okta({ ...options, clientAuth: 'client_secret_post' }), record);

    expect(sent[0]!.authorization).toBe(`Basic ${btoa('mcp%20client:s%3Acret')}`);
    expect(sent[0]!.body).not.toContain('client_secret');
    expect(sent[1]!.authorization).toBeNull();
    expect(new URLSearchParams(sent[1]!.body).get('client_secret')).toBe('s:cret');
  });

  it("uses the provider's expiry and refuses an expired token", async () => {
    const provider = google({ clientId: 'mcp-client' });
    const soon = Math.floor(Date.now() / 1000) + 120;
    expect(
      (await verify(provider, googleAnswering({ aud: 'mcp-client', exp: String(soon) }))).expiresAt,
    ).toBe(soon);
    await expect(
      verify(provider, googleAnswering({ aud: 'mcp-client', exp: String(soon - 600) })),
    ).rejects.toThrow('expired');
  });

  it('asks the provider once per token until the cache entry or the token lapses', async () => {
    let clock = 1_000_000_000_000;
    let lookups = 0;
    const exp = clock / 1000 + 90;

    const fetch: typeof globalThis.fetch = async (input) => {
      if (urlOf(input).endsWith('/introspect')) {
        lookups += 1;

        return Response.json({ active: true, token_type: 'Bearer', aud: [PROXY.href], exp });
      }

      return Response.json({ sub: '1', email: 'dana@foo.com', email_verified: true });
    };

    const provider = okta({
      url: 'https://acme.okta.com',
      clientId: 'c',
      clientSecret: 's',
      resourceServerUrl: PROXY,
    });

    const { tokenVerifier } = providerLogin(
      provider,
      { resourceServerUrl: PROXY },
      { fetch, now: () => clock },
    );

    await tokenVerifier.verifyAccessToken('t');
    await tokenVerifier.verifyAccessToken('t');
    expect(lookups).toBe(1);

    clock += 61_000; // past the one-minute cache
    await tokenVerifier.verifyAccessToken('t');
    expect(lookups).toBe(2);

    clock += 30_000; // past the token's own expiry, inside a fresh cache minute
    await expect(tokenVerifier.verifyAccessToken('t')).rejects.toThrow('expired');
    expect(lookups).toBe(3);
  });

  it('will not stand up a provider with no audience check unless told to', () => {
    expect(() =>
      providerLogin(clerk({ url: 'https://clerk.example.com' }), { resourceServerUrl: PROXY }),
    ).toThrow('allowUnboundTokens');
  });

  it('reads a GitHub person from their primary email, and refuses one with no primary address', async () => {
    const provider = github({ clientId: 'mcp-client', clientSecret: 's' });

    const info = await verify(
      provider,
      githubAnswering([
        { email: 'old@foo.com', primary: false, verified: true },
        { email: 'dana@foo.com', primary: true, verified: true },
      ]),
    );

    expect(info.extra).toMatchObject({ sub: '7', email: 'dana@foo.com' });
    await expect(verify(provider, githubAnswering([]))).rejects.toThrow('did not recognise');
  });

  it('reads a Microsoft person from Graph, once told to accept unbound tokens', async () => {
    const fetch = stub(() => Response.json({ id: 'u1', userPrincipalName: 'dana@foo.com' }));

    const { tokenVerifier } = providerLogin(
      microsoft({ tenant: 'foo' }),
      { resourceServerUrl: PROXY, allowUnboundTokens: true },
      fetch,
    );

    expect((await tokenVerifier.verifyAccessToken('t')).extra).toMatchObject({
      sub: 'u1',
      email: 'dana@foo.com',
    });
  });

  it('refuses an Okta refresh token, which introspection also calls active', async () => {
    const fetch = stub((url) =>
      url.endsWith('/introspect')
        ? Response.json({ active: true, token_type: 'refresh_token', aud: [PROXY.href] })
        : Response.json({ sub: '1', email: 'dana@foo.com', email_verified: true }),
    );

    const provider = okta({
      url: 'https://acme.okta.com',
      clientId: 'c',
      clientSecret: 's',
      resourceServerUrl: PROXY,
    });

    await expect(verify(provider, fetch)).rejects.toThrow('not issued for this server');
  });
});
