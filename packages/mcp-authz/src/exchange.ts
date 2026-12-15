import { z } from 'zod';
import { metadataUrls } from './discovery';
import { secretDigest } from './upstream';
import type { Caller } from './upstream';
import type { Principal } from './policy';

/**
 * Per-user upstream tokens, instead of one service key for everyone.
 *
 * The caller's verified token is exchanged (RFC 8693) for one the upstream
 * accepts, so the upstream sees, and can limit and audit, the person. With
 * `identityAssertion`, it is the ID-JAG flow: the caller's IdP first issues an
 * identity assertion grant for the upstream's AS, which the proxy then
 * redeems there (RFC 7523 jwt-bearer). The caller's token itself is never
 * passed through to the upstream.
 *
 * Each AS is pinned by issuer: its metadata must name exactly that issuer
 * before a client secret is sent to its token endpoint. Without the pin, a
 * server that can answer metadata requests could name its own token endpoint
 * and collect the secret.
 */

export type ClientCredentials = {
  /** The AS issuer, exactly. Its metadata must name it, or nothing is sent. */
  issuer: string;
  clientId: string;
  clientSecret: string;
};

export type TokenExchangeOptions = ClientCredentials & {
  /** The upstream resource the token is for (RFC 8707). */
  resource: string;
  scope?: string;
  /**
   * ID-JAG: the caller's IdP, which turns the caller's token into an identity
   * assertion grant for `issuer`. Omit to exchange at `issuer` directly.
   */
  identityAssertion?: ClientCredentials;
  fetch?: typeof globalThis.fetch;
};

const METADATA = z.object({ issuer: z.string(), token_endpoint: z.url() }).loose();
const ISSUED = z.object({ access_token: z.string().min(1), expires_in: z.number().optional() }).loose();

const GRANT = {
  exchange: 'urn:ietf:params:oauth:grant-type:token-exchange',
  jwtBearer: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
};

const TOKEN_TYPE = {
  access: 'urn:ietf:params:oauth:token-type:access_token',
  idJag: 'urn:ietf:params:oauth:token-type:id-jag',
};

/** Exchanged tokens are reused until this long before they expire. */
const MARGIN_SECONDS = 30;

/** The most exchanged tokens held at once; the oldest goes first. */
const MAX_CACHED = 1000;

function isSecure(url: string): boolean {
  const { protocol, hostname } = new URL(url);

  return protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(hostname);
}

/** The first metadata document the issuer publishes, where RFC 8414 and then OIDC Discovery put it. */
async function metadataOf(
  issuer: string,
  fetchFn: typeof globalThis.fetch,
): Promise<z.infer<typeof METADATA> | undefined> {
  for (const url of metadataUrls(issuer)) {
    const response = await fetchFn(url).catch(() => undefined);
    const body: unknown = response?.ok === true ? await response.json().catch(() => undefined) : undefined;
    const metadata = METADATA.safeParse(body).data;

    if (metadata !== undefined) {
      return metadata;
    }
  }

  return undefined;
}

/** The pinned AS's token endpoint, once its metadata has named exactly that issuer. */
async function tokenEndpoint(as: ClientCredentials, fetchFn: typeof globalThis.fetch): Promise<string> {
  // Metadata read in the clear can be rewritten in transit, issuer name and all: the pin means nothing then.
  if (!isSecure(as.issuer)) {
    throw new Error(
      `The authorization server ${as.issuer} is not https: no metadata read, no credentials sent.`,
    );
  }

  const metadata = await metadataOf(as.issuer, fetchFn);

  if (metadata === undefined || metadata.issuer !== as.issuer) {
    throw new Error(
      `The authorization server at ${as.issuer} names itself ${metadata?.issuer ?? 'nothing'}, not ${as.issuer}: no credentials sent.`,
    );
  }

  if (!isSecure(metadata.token_endpoint)) {
    throw new Error(`${as.issuer} names a token endpoint over plain HTTP: no credentials sent.`);
  }

  return metadata.token_endpoint;
}

type Issued = z.infer<typeof ISSUED>;

async function grant(
  as: ClientCredentials,
  form: URLSearchParams,
  fetchFn: typeof globalThis.fetch,
): Promise<Issued> {
  const endpoint = await tokenEndpoint(as, fetchFn);

  const response = await fetchFn(endpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: `Basic ${btoa(`${encodeURIComponent(as.clientId)}:${encodeURIComponent(as.clientSecret)}`)}`,
    },
    body: form,
  });

  const issued = ISSUED.safeParse(response.ok ? await response.json() : undefined).data;

  if (issued === undefined) {
    throw new Error(`${as.issuer} refused the token request (${response.status}).`);
  }

  return issued;
}

/** A token-exchange request for the caller's token, with the scope when one is asked for. */
function exchangeForm(
  options: TokenExchangeOptions,
  token: string,
  extra: { requested_token_type: string; audience: string } | undefined,
): URLSearchParams {
  const form = new URLSearchParams({
    grant_type: GRANT.exchange,
    subject_token: token,
    subject_token_type: TOKEN_TYPE.access,
    resource: options.resource,
    ...extra,
  });

  if (options.scope !== undefined) {
    form.set('scope', options.scope);
  }

  return form;
}

/** One exchange: straight to the upstream's AS, or through the caller's IdP first (ID-JAG). */
async function exchange(
  options: TokenExchangeOptions,
  token: string,
  fetchFn: typeof globalThis.fetch,
): Promise<Issued> {
  if (options.identityAssertion === undefined) {
    return grant(options, exchangeForm(options, token, undefined), fetchFn);
  }

  const assertion = await grant(
    options.identityAssertion,
    exchangeForm(options, token, { requested_token_type: TOKEN_TYPE.idJag, audience: options.issuer }),
    fetchFn,
  );

  return grant(
    options,
    new URLSearchParams({ grant_type: GRANT.jwtBearer, assertion: assertion.access_token }),
    fetchFn,
  );
}

/**
 * An upstream `bearer` that exchanges each caller's token for their own
 * upstream token, reused until shortly before it expires.
 */
export function tokenExchange<P extends string = string>(
  options: TokenExchangeOptions,
): (principal: Principal<P>, caller: Caller) => Promise<string> {
  const fetchFn = options.fetch ?? globalThis.fetch;
  const cache = new Map<string, { token: string; until: number }>();

  return async (_principal, caller) => {
    const key = await secretDigest(caller.token);
    const now = Date.now() / 1000;
    const cached = cache.get(key);

    if (cached !== undefined && cached.until > now) {
      return cached.token;
    }

    const issued = await exchange(options, caller.token, fetchFn);

    cache.delete(key);
    cache.set(key, { token: issued.access_token, until: now + (issued.expires_in ?? 0) - MARGIN_SECONDS });

    for (const oldest of cache.keys()) {
      if (cache.size <= MAX_CACHED) {
        break;
      }

      cache.delete(oldest);
    }

    return issued.access_token;
  };
}
