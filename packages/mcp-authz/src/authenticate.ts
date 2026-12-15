import { getOAuthProtectedResourceMetadataUrl, requireBearerAuth } from '@modelcontextprotocol/server';
import type { AuthInfo, OAuthTokenVerifier } from '@modelcontextprotocol/server';
import { memoryReplayCache, verifyDpop } from './dpop';

/**
 * Who is calling, checked once where a request enters the deployment.
 *
 * A portal, and code mode in front of it, turn one incoming request into many
 * internal ones. Checking each of those again would accept a DPoP proof more
 * than once (each server's proxy keeping its own replay cache) or, for code
 * mode's own calls, refuse the second use of the caller's single proof. So the
 * edge checks the incoming request, and each internal request it makes is
 * vouched for with the identity it established.
 */

/** Checks an incoming request's credentials: who is calling, or the refusal to answer with. */
export type Authenticate = (request: Request) => Promise<AuthInfo | Response>;

// Only requests this package makes are ever in here: nothing that arrives over HTTP can be.
const vouched = new WeakMap<Request, AuthInfo>();

/** Marks an internal request as made for a caller already authenticated at the edge. */
export function vouch(request: Request, auth: AuthInfo): Request {
  vouched.set(request, auth);

  return request;
}

/**
 * The baseline OAuth check: a valid token for this resource, with the required
 * scopes, and with a fresh DPoP proof bound to it when DPoP is required. A
 * request this package vouched for is the identity it was made for.
 */
export function createAuthenticator(options: {
  tokenVerifier: OAuthTokenVerifier;
  resourceServerUrl: URL;
  requiredScopes: Array<string>;
  dpop?: 'required' | undefined;
}): Authenticate {
  const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(options.resourceServerUrl);

  const bearer = requireBearerAuth({
    verifier: options.tokenVerifier,
    requiredScopes: options.requiredScopes,
    resourceMetadataUrl,
  });

  const replay = options.dpop === 'required' ? memoryReplayCache() : undefined;

  return async (request) => {
    const internal = vouched.get(request);

    if (internal !== undefined) {
      return internal;
    }

    return replay === undefined
      ? bearer(request)
      : verifyDpop(request, {
          publicUrl: options.resourceServerUrl,
          replay,
          verify: bearer,
          resourceMetadataUrl,
        });
  };
}
