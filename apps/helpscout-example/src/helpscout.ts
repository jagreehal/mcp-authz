import { z } from 'zod';

const jsonBody = z.json();

/** A Help Scout API answer, checked to be JSON and otherwise passed through. */
export type Json = z.infer<typeof jsonBody>;

export type Query = Record<string, string | undefined>;

export type HelpScoutClient = (path: string, query?: Query) => Promise<Json>;

const tokenBody = z.object({ access_token: z.string(), expires_in: z.number() });

/** Docs API: Basic auth, key as username, `X` as password. */
export function docsClient(apiKey: string, fetchFn: typeof fetch = fetch): HelpScoutClient {
  const authorization = `Basic ${Buffer.from(`${apiKey}:X`).toString('base64')}`;

  return async (path, query = {}) =>
    getJson(fetchFn, { url: new URL(path, 'https://docsapi.helpscout.net/v1/'), query, authorization });
}

/** Mailbox API 2.0: client credentials, token good for 2 days, refreshed on expiry. */
export function mailboxClient(
  appId: string,
  appSecret: string,
  fetchFn: typeof fetch = fetch,
): HelpScoutClient {
  let token: { value: string; expiresAt: number } | undefined;

  async function bearer(): Promise<string> {
    if (token && Date.now() < token.expiresAt) {
      return token.value;
    }

    const response = await fetchFn('https://api.helpscout.net/v2/oauth2/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: appId,
        client_secret: appSecret,
      }),
    });

    if (!response.ok) {
      throw new Error(`Help Scout token request failed: HTTP ${response.status}`);
    }

    const body = tokenBody.parse(await response.json());
    // Renew a minute early so a call never straddles the expiry.
    token = { value: body.access_token, expiresAt: Date.now() + (body.expires_in - 60) * 1000 };

    return token.value;
  }

  return async (path, query = {}) =>
    getJson(fetchFn, {
      url: new URL(path, 'https://api.helpscout.net/v2/'),
      query,
      authorization: `Bearer ${await bearer()}`,
    });
}

type JsonRequest = { url: URL; query: Query; authorization: string };

async function getJson(fetchFn: typeof fetch, { url, query, authorization }: JsonRequest): Promise<Json> {
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined) {
      url.searchParams.set(key, value);
    }
  }

  const response = await fetchFn(url, {
    headers: { Authorization: authorization, Accept: 'application/json' },
  });

  if (!response.ok) {
    throw new Error(`Help Scout ${url.pathname}: HTTP ${response.status}`);
  }

  return jsonBody.parse(await response.json());
}
