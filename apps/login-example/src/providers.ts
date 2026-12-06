import type { OAuthMetadata } from '@modelcontextprotocol/server';
import { z } from 'zod';

const jsonValue = z.json();

type Json = z.infer<typeof jsonValue>;

/** Who a token belongs to, as the provider vouches for it. */
export type Who = {
  sub: string;
  email: string;
  /** Only a provider-verified address may satisfy an `email` or `domain` rule. */
  emailVerified: boolean;
  domain?: string;
  claims: Record<string, Json | undefined>;
};

type Fetch = typeof globalThis.fetch;

/** A sign-in provider with opaque access tokens, which the provider describes on request. */
export type Provider = {
  name: string;
  oauthMetadata: OAuthMetadata;
  /**
   * What a token must have been granted for `whoIs` to answer. The proxy
   * advertises these, so a client asks the provider for them at sign-in.
   */
  scopes: Array<string>;
  /** Undefined when the provider does not recognise the token. */
  whoIs(token: string, fetch: Fetch): Promise<Who | undefined>;
  /**
   * Whether the provider issued the token for this server, as opposed to
   * another app the same person uses. Undefined when it did not; otherwise
   * when the token expires, if the provider says.
   */
  issuedHere?(token: string, fetch: Fetch): Promise<Issued | undefined>;
};

/** A token the provider issued for this server. `expiresAt` is in epoch seconds. */
export type Issued = { expiresAt?: number };

/** Providers report expiry as a number or a numeric string. */
const expiry = z.union([z.number(), z.string()]).optional();

const issued = (exp: z.infer<typeof expiry>): Issued => {
  const expiresAt = Number(exp);

  return Number.isFinite(expiresAt) && expiresAt > 0 ? { expiresAt } : {};
};

type Endpoints = { issuer: string; authorize: string; token: string; scopes: Array<string> };

const metadata = ({ issuer, authorize, token, scopes }: Endpoints): OAuthMetadata => ({
  issuer,
  authorization_endpoint: authorize,
  token_endpoint: token,
  response_types_supported: ['code'],
  code_challenge_methods_supported: ['S256'],
  scopes_supported: scopes,
});

/** The body of a successful answer, or undefined when the request failed or the body has another shape. */
async function json<T>(response: Response, schema: z.ZodType<T>): Promise<T | undefined> {
  return response.ok ? schema.safeParse(await response.json()).data : undefined;
}

const bearer = (token: string) => ({
  headers: { authorization: `Bearer ${token}`, accept: 'application/json' },
});

// Every field is kept as a claim, so policy rules can match on any of them.
const userinfo = z
  .object({
    sub: z.string().min(1),
    email: z.string().min(1),
    email_verified: jsonValue.optional(),
    hd: z.string().optional(),
  })
  .catchall(jsonValue);

/** The OIDC userinfo answer most providers give. */
async function oidcUserinfo(url: string, token: string, fetch: Fetch): Promise<Who | undefined> {
  const me = await json(await fetch(url, bearer(token)), userinfo);

  if (me === undefined) {
    return undefined;
  }

  return {
    sub: me.sub,
    email: me.email,
    emailVerified: me.email_verified === true,
    domain: me.hd,
    claims: me,
  };
}

const googleTokenInfo = z.object({ aud: z.string().optional(), exp: expiry });

/**
 * Google. `issuedHere` asks `tokeninfo` for the token's client ID. Pass
 * `emulator` to use a local Google emulator, which has no `tokeninfo`.
 */
export function google({ clientId, emulator }: { clientId: string; emulator?: string }): Provider {
  const base = emulator ?? 'https://accounts.google.com';
  const local = emulator !== undefined && emulator !== '';

  const userinfoUrl = local
    ? `${emulator}/oauth2/v2/userinfo`
    : 'https://openidconnect.googleapis.com/v1/userinfo';

  const scopes = ['openid', 'email'];

  const provider: Provider = {
    name: 'google',
    scopes,
    oauthMetadata: metadata({
      issuer: base,
      authorize: `${base}/o/oauth2/v2/auth`,
      token: local ? `${emulator}/oauth2/token` : 'https://oauth2.googleapis.com/token',
      scopes,
    }),
    whoIs: (token, fetch) => oidcUserinfo(userinfoUrl, token, fetch),
  };

  if (!local) {
    provider.issuedHere = async (token, fetch) => {
      const url = `https://oauth2.googleapis.com/tokeninfo?access_token=${encodeURIComponent(token)}`;
      const answer = await json(await fetch(url), googleTokenInfo);

      return answer?.aud === clientId ? issued(answer.exp) : undefined;
    };
  }

  return provider;
}

const introspection = z.object({
  active: z.boolean().optional(),
  token_type: z.string().optional(),
  aud: z.union([z.string(), z.array(z.string())]).optional(),
  exp: expiry,
});

/**
 * Okta, with a custom authorization server whose audience is this server's
 * URL. Introspection returns the token's audience, so `issuedHere` binds the
 * token to the MCP URL, as the library's JWKS verifier does.
 */
export function okta({
  url,
  authServerId = 'default',
  clientId,
  clientSecret,
  clientAuth = 'client_secret_basic',
  resourceServerUrl,
}: {
  url: string;
  authServerId?: string;
  clientId: string;
  clientSecret: string;
  /**
   * How this server authenticates to the introspection endpoint. It must match
   * the client's "Client authentication" setting in Okta, whose default for a
   * web app is `client_secret_basic`.
   */
  clientAuth?: 'client_secret_basic' | 'client_secret_post';
  resourceServerUrl: URL;
}): Provider {
  const base = `${url}/oauth2/${authServerId}`;
  const scopes = ['openid', 'email'];
  // RFC 6749 §2.3.1: form-encode each half, then base64 the pair.
  const basic = `Basic ${btoa(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`)}`;

  return {
    name: 'okta',
    scopes,
    oauthMetadata: metadata({
      issuer: base,
      authorize: `${base}/v1/authorize`,
      token: `${base}/v1/token`,
      scopes,
    }),
    whoIs: (token, fetch) => oidcUserinfo(`${base}/v1/userinfo`, token, fetch),
    async issuedHere(token, fetch) {
      const headers = new Headers({ accept: 'application/json' });
      const body = new URLSearchParams({ token, token_type_hint: 'access_token' });

      if (clientAuth === 'client_secret_basic') {
        headers.set('authorization', basic);
      } else {
        body.set('client_id', clientId);
        body.set('client_secret', clientSecret);
      }

      const answer = await json(
        await fetch(`${base}/v1/introspect`, { method: 'POST', headers, body }),
        introspection,
      );

      const audiences = [answer?.aud ?? []].flat();

      // Introspection reports refresh tokens as active too, so check the type.
      return answer?.active === true &&
        answer.token_type === 'Bearer' &&
        audiences.includes(resourceServerUrl.href)
        ? issued(answer.exp)
        : undefined;
    },
  };
}

const graphMe = z.object({ id: z.string().min(1), userPrincipalName: z.string().min(1) }).catchall(jsonValue);

/**
 * Microsoft Entra ID. The email comes from Graph's `userPrincipalName`, whose
 * domain the tenant has verified. For an audience check, issue Entra access
 * tokens for your own app ID and use the library's JWKS verifier.
 */
export function microsoft({
  tenant = 'organizations',
  emulator,
}: {
  tenant?: string;
  emulator?: string;
}): Provider {
  const login = emulator ?? `https://login.microsoftonline.com/${tenant}`;
  const graph = emulator ?? 'https://graph.microsoft.com';
  // Graph's /me needs User.Read.
  const scopes = ['User.Read'];

  return {
    name: 'microsoft',
    scopes,
    oauthMetadata: metadata({
      issuer: `${login}/v2.0`,
      authorize: `${login}/oauth2/v2.0/authorize`,
      token: `${login}/oauth2/v2.0/token`,
      scopes,
    }),
    async whoIs(token, fetch) {
      const me = await json(await fetch(`${graph}/v1.0/me`, bearer(token)), graphMe);

      if (me === undefined) {
        return undefined;
      }

      return { sub: me.id, email: me.userPrincipalName, emailVerified: true, claims: me };
    },
  };
}

/** Clerk as an OAuth provider, at your Clerk frontend API URL. */
export function clerk({ url }: { url: string }): Provider {
  const scopes = ['openid', 'email'];

  return {
    name: 'clerk',
    scopes,
    oauthMetadata: metadata({
      issuer: url,
      authorize: `${url}/oauth/authorize`,
      token: `${url}/oauth/token`,
      scopes,
    }),
    whoIs: (token, fetch) => oidcUserinfo(`${url}/oauth/userinfo`, token, fetch),
  };
}

const githubUser = z.object({ id: z.number().refine((id) => id !== 0), login: z.string().optional() });

const githubEmails = z.array(z.object({ email: z.string(), primary: z.boolean(), verified: z.boolean() }));

/**
 * GitHub. Identity is the numeric user ID, and the email is the primary
 * address with GitHub's verified flag. `issuedHere` asks GitHub whether the
 * token belongs to your OAuth app. Pass `emulator` to use a local emulator.
 */
export function github({
  clientId,
  clientSecret,
  emulator,
}: {
  clientId: string;
  clientSecret: string;
  emulator?: string;
}): Provider {
  const web = emulator ?? 'https://github.com';
  const api = emulator ?? 'https://api.github.com';
  // /user/emails needs user:email.
  const scopes = ['user:email'];

  const provider: Provider = {
    name: 'github',
    scopes,
    oauthMetadata: metadata({
      issuer: web,
      authorize: `${web}/login/oauth/authorize`,
      token: `${web}/login/oauth/access_token`,
      scopes,
    }),
    async whoIs(token, fetch) {
      const user = await json(await fetch(`${api}/user`, bearer(token)), githubUser);
      const emails = await json(await fetch(`${api}/user/emails`, bearer(token)), githubEmails);
      const primary = emails?.find((entry) => entry.primary);

      if (user === undefined || primary === undefined) {
        return undefined;
      }

      return {
        sub: String(user.id),
        email: primary.email,
        emailVerified: primary.verified,
        claims: { login: user.login },
      };
    },
  };

  if (emulator === undefined || emulator === '') {
    provider.issuedHere = async (token, fetch) => {
      const answer = await fetch(`${api}/applications/${clientId}/token`, {
        method: 'POST',
        headers: {
          authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
          accept: 'application/vnd.github+json',
        },
        body: JSON.stringify({ access_token: token }),
      });

      // GitHub OAuth app tokens do not expire.
      return answer.ok ? {} : undefined;
    };
  }

  return provider;
}
