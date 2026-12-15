import { story } from 'executable-stories-vitest';
import { describe, expect, it } from 'vitest';
import { newKey, proof } from './__tests__/dpop-proof';
import { proxyFixture, rpc, stubJwks, token, useProxyFixture } from './__tests__/proxy-fixture';

useProxyFixture();

async function proxy() {
  stubJwks();

  return (await proxyFixture({ dpop: 'required' })).proxy;
}

/** tools/list with this Authorization and DPoP header. */
async function list(authorization: string, dpop?: string) {
  return rpc(
    'tools/list',
    {},
    {
      headers:
        dpop === undefined ? { Authorization: authorization } : { Authorization: authorization, DPoP: dpop },
    },
  );
}

describe('a deployment that requires DPoP', () => {
  it('serves a bound token with a fresh proof from its key', async ({ task }) => {
    story.init(task, { tags: ['dpop'], covers: ['src/dpop.ts'] });
    const handler = await proxy();
    const key = await newKey();
    const bound = await token('dana@acme.com', { jkt: key.jkt });

    story.when('the client sends Authorization: DPoP with a proof signed by the bound key');
    const response = await handler(await list(`DPoP ${bound}`, await proof(key, bound)));

    story.then('the listing comes back');
    expect(response.status).toBe(200);
  });

  it('refuses a Bearer token, even with a good proof, saying DPoP is required', async ({ task }) => {
    story.init(task, { tags: ['dpop'], covers: ['src/dpop.ts'] });
    const handler = await proxy();
    const key = await newKey();
    const bound = await token('dana@acme.com', { jkt: key.jkt });
    const response = await handler(await list(`Bearer ${bound}`, await proof(key, bound)));

    expect(response.status).toBe(401);
    expect(response.headers.get('www-authenticate')).toContain('DPoP algs=');
  });

  it('refuses a stolen token whose proof is signed by another key', async ({ task }) => {
    story.init(task, { tags: ['dpop'], covers: ['src/dpop.ts'] });
    const handler = await proxy();
    const [owner, thief] = [await newKey(), await newKey()];
    const bound = await token('dana@acme.com', { jkt: owner.jkt });

    story.when('someone holding only the token signs a proof with their own key');
    const response = await handler(await list(`DPoP ${bound}`, await proof(thief, bound)));

    story.then('it is refused: the token is bound to the owner key');
    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({
      error_description: 'The token is not bound to the key that signed this proof.',
    });
  });

  it('refuses a replayed proof, and a proof made for another URL', async () => {
    const handler = await proxy();
    const key = await newKey();
    const bound = await token('dana@acme.com', { jkt: key.jkt });
    const once = await proof(key, bound);

    expect((await handler(await list(`DPoP ${bound}`, once))).status).toBe(200);
    expect((await handler(await list(`DPoP ${bound}`, once))).status).toBe(401);

    const elsewhere = await proof(key, bound, { htu: 'https://other.example/mcp' });

    expect((await handler(await list(`DPoP ${bound}`, elsewhere))).status).toBe(401);
  });

  it('refuses a proof made for another token', async () => {
    const handler = await proxy();
    const key = await newKey();
    const bound = await token('dana@acme.com', { jkt: key.jkt });
    const other = await token('alice@acme.com', { jkt: key.jkt });
    const response = await handler(await list(`DPoP ${bound}`, await proof(key, other)));

    expect(await response.json()).toMatchObject({ error_description: 'The DPoP proof names another token.' });
  });

  it('refuses a signed proof whose htu is not a URL, as a 401 and not a crash', async () => {
    const handler = await proxy();
    const key = await newKey();
    const bound = await token('dana@acme.com', { jkt: key.jkt });

    const response = await handler(
      await list(`DPoP ${bound}`, await proof(key, bound, { htu: 'not-a-url' })),
    );

    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({
      error_description: 'The DPoP proof lacks htm, htu (as a URL), iat, jti or ath.',
    });
  });
});
