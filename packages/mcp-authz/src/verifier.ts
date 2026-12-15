import { OAuthError, OAuthErrorCode } from '@modelcontextprotocol/server';
import type { AuthInfo, OAuthMetadata, OAuthTokenVerifier } from '@modelcontextprotocol/server';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import type { JWTPayload } from 'jose';
import { z } from 'zod';
import { VERIFIED_CLAIMS } from './identity';
import type { Identity } from './identity';

/**
 * Token verification, the one thing the SDK deliberately leaves to you.
 *
 * `authInfo` is strictly pass-through in the SDK: it is never derived from
 * request headers, and no token is checked unless we check it. So this file is
 * the security boundary of the whole server.
 *
 * The authorization server is something that already exists (WorkOS, Stytch,
 * Auth0) doing dynamic client registration / CIMD and Google Workspace login.
 * Google cannot play that role itself: it has no DCR/CIMD, and it will not
 * mint a token whose audience is this server.
 */

export type VerifierOptions = {
  /** The AS issuer, e.g. `https://auth.acme.com`. Must match the token's `iss`. */
  issuer: string;
  /** Where the AS publishes its signing keys. */
  jwksUri: string;
  /**
   * This server's public URL. A token minted for a different resource is
   * refused even when its signature is valid (RFC 8707).
   */
  resource: URL;
  /**
   * Restrict to one Google Workspace domain, checked against the `hd` claim
   * the AS passes through. Omit to accept any domain the AS admits.
   */
  allowedDomain?: string;
  /** Claim carrying the verified email. Auth0 and WorkOS both use `email`. */
  emailClaim?: string;
  /** Claim proving the email was verified. Defaults to `email_verified`. */
  emailVerifiedClaim?: string;
  /** Require an explicit `true` verified-email claim. Defaults to true. */
  requireEmailVerified?: boolean;
  /**
   * Require an email in every token. Defaults to true. Set false to accept an
   * agent that signs in as itself, such as an OAuth client-credentials token:
   * its identity is its `sub`, which a policy rule names. Email and domain
   * rules never match it, and neither does `allowedDomain`; a rule with no
   * `match` does. A token that does carry an email is checked as before.
   */
  requireEmail?: boolean;
  /**
   * Trust this issuer to vouch for the client acting for the caller, and set
   * `Identity.client` from the token's `client_id` or `azp`, so boundaries can
   * key on it. Only for an AS that authenticates its clients (CIMD, a
   * registered confidential client): a self-registered name proves nothing.
   * Defaults to false, when no identity carries a client.
   */
  trustClientId?: boolean;
};

const invalidToken = (message: string) => new OAuthError(OAuthErrorCode.InvalidToken, message);

const text = z.string();
const nonEmpty = z.string().min(1);

/** OAuth scope is a space-delimited string; some servers send an array anyway. */
const scopesSchema = z.union([
  z.array(z.unknown()).transform((scopes) => scopes.flatMap((s) => text.safeParse(s).data ?? [])),
  text.transform((scope) => scope.split(' ').filter(Boolean)),
]);

type ClaimRules = {
  emailClaim: string;
  emailVerifiedClaim: string;
  requireEmail: boolean;
  requireEmailVerified: boolean;
};

function emailOf(payload: JWTPayload, rules: ClaimRules) {
  const email = nonEmpty.safeParse(payload[rules.emailClaim]).data;

  if (email === undefined) {
    if (rules.requireEmail) {
      throw invalidToken(`Token carries no '${rules.emailClaim}' claim, so there is no identity to map.`);
    }

    return { email, emailVerified: false };
  }

  if (rules.requireEmailVerified && payload[rules.emailVerifiedClaim] !== true) {
    throw invalidToken(
      `Token does not prove '${rules.emailClaim}' with '${rules.emailVerifiedClaim}: true'.`,
    );
  }

  // Past the check above, either verification is not required or it was proven.
  return { email, emailVerified: true };
}

function domainOf(payload: JWTPayload, allowedDomain: string | undefined): string | undefined {
  const domain = text.safeParse(payload.hd).data;

  if (
    allowedDomain !== undefined &&
    allowedDomain !== '' &&
    domain?.toLowerCase() !== allowedDomain.toLowerCase()
  ) {
    throw invalidToken(`Token is for ${domain ?? 'an unknown domain'}, not ${allowedDomain}.`);
  }

  return domain;
}

/**
 * A JWKS-backed verifier. Keys are fetched once and cached by `jose`, which
 * also handles rotation, so a key roll at the AS does not need a redeploy.
 */
export function jwksVerifier(options: VerifierOptions): OAuthTokenVerifier & {
  identityOf: (auth: AuthInfo) => Identity;
} {
  const jwks = createRemoteJWKSet(new URL(options.jwksUri));

  const rules: ClaimRules = {
    emailClaim: options.emailClaim ?? 'email',
    emailVerifiedClaim: options.emailVerifiedClaim ?? 'email_verified',
    requireEmail: options.requireEmail ?? true,
    requireEmailVerified: options.requireEmailVerified ?? true,
  };

  // Compared without the hash fragment, per the AuthInfo.resource contract.
  const resourceUrl = new URL(options.resource.href);
  resourceUrl.hash = '';
  const expectedResource = resourceUrl.href;

  async function verifiedPayload(token: string): Promise<JWTPayload> {
    try {
      // `audience` is the resource-indicator check. Without it, a token
      // minted for another service could be replayed here.
      const verified = await jwtVerify(token, jwks, {
        issuer: options.issuer,
        audience: expectedResource,
      });

      return verified.payload;
    } catch (error) {
      throw invalidToken(`Token rejected: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  return {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      const payload = await verifiedPayload(token);
      const expiresAt = z.number().safeParse(payload.exp).data;

      if (expiresAt === undefined) {
        throw invalidToken('Token has no `exp` claim.');
      }

      const { email, emailVerified } = emailOf(payload, rules);
      const sub = nonEmpty.safeParse(payload.sub).data;

      if (sub === undefined) {
        throw invalidToken('Token has no `sub` claim, so there is no stable subject to bind to.');
      }

      const domain = domainOf(payload, options.allowedDomain);

      return {
        token,
        clientId: text.safeParse(payload.client_id).data ?? text.safeParse(payload.azp).data ?? sub,
        scopes: scopesSchema.safeParse(payload.scope).data ?? [],
        expiresAt,
        resource: options.resource,
        // The whole payload rides along so policy can match on IdP group claims
        // without this file having to know which claim an IdP puts them in.
        extra: {
          issuer: options.issuer,
          sub,
          email,
          emailVerified,
          domain,
          client: clientOf(payload, options),
          claims: payload,
        },
      };
    },

    identityOf: identityFromAuth,
  };
}

/** The token verifier a resource server uses, and how it maps a verified token to an identity. */
export type ResolvedVerifier = {
  tokenVerifier: OAuthTokenVerifier;
  mapIdentity: (auth: AuthInfo) => Identity;
};

/**
 * The verifier a resource server ends up with, however it was configured.
 *
 * Every entry point here faces the same three choices — bring your own
 * verifier, configure the built-in one, or say nothing and let discovery fill
 * it in — and has to refuse the same contradiction between the first two. Doing
 * that in one place is what stops two entry points disagreeing about which
 * issuer a token is checked against, or which audience it must carry.
 */
export function verifierFor(options: {
  oauthMetadata: OAuthMetadata;
  resourceServerUrl: URL;
  verifier?: Partial<VerifierOptions>;
  tokenVerifier?: OAuthTokenVerifier;
  identityFromAuth?: (auth: AuthInfo) => Identity;
}): ResolvedVerifier {
  if (options.tokenVerifier !== undefined && options.verifier !== undefined) {
    throw new Error('Pass either `tokenVerifier` or built-in `verifier` options, not both.');
  }

  if (options.tokenVerifier !== undefined) {
    return {
      tokenVerifier: options.tokenVerifier,
      mapIdentity: options.identityFromAuth ?? identityFromAuth,
    };
  }

  const builtIn = builtInVerifier(options);

  return { tokenVerifier: builtIn, mapIdentity: options.identityFromAuth ?? builtIn.identityOf };
}

function builtInVerifier(options: {
  oauthMetadata: OAuthMetadata;
  resourceServerUrl: URL;
  verifier?: Partial<VerifierOptions>;
}) {
  // The SDK types `jwks_uri` loosely, so parse it rather than trust it.
  const published = text.safeParse(options.oauthMetadata.jwks_uri).data;
  const jwksUri = options.verifier?.jwksUri ?? published;

  if (jwksUri === undefined || jwksUri === '') {
    throw new Error(
      'No JWKS to verify tokens against. Set `verifier.jwksUri`, use a custom ' +
        '`tokenVerifier`, or use `discoverOAuth(issuer)`, whose metadata carries `jwks_uri`.',
    );
  }

  return jwksVerifier({
    ...options.verifier,
    jwksUri,
    issuer: options.verifier?.issuer ?? options.oauthMetadata.issuer,
    resource: options.verifier?.resource ?? options.resourceServerUrl,
  });
}

const subjectSchema = z.object({ issuer: nonEmpty, sub: nonEmpty });

/** The vouched-for client, or nothing when this issuer is not trusted to vouch for one. */
function clientOf(payload: JWTPayload, options: VerifierOptions): string | undefined {
  return options.trustClientId === true
    ? (nonEmpty.safeParse(payload.client_id).data ?? nonEmpty.safeParse(payload.azp).data)
    : undefined;
}

/** Default identity mapper for custom verifiers using `AuthInfo.extra`. */
export function identityFromAuth(auth: AuthInfo): Identity {
  const extra = auth.extra ?? {};
  const subject = subjectSchema.safeParse(extra);

  if (!subject.success) {
    throw invalidToken('Verified token carried no issuer or subject.');
  }

  const email = nonEmpty.optional().safeParse(extra.email);

  if (!email.success) {
    throw invalidToken('Verified token carried an invalid email.');
  }

  const identity: Identity = {
    issuer: subject.data.issuer,
    sub: subject.data.sub,
    email: email.data,
    emailVerified: extra.emailVerified === true,
    domain: text.safeParse(extra.domain).data,
    claims: VERIFIED_CLAIMS.parse(extra.claims),
  };

  const client = nonEmpty.safeParse(extra.client).data;

  if (client !== undefined) {
    identity.client = client;
  }

  return identity;
}
