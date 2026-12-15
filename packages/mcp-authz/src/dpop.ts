import type { AuthInfo } from '@modelcontextprotocol/server';
import { base64url, calculateJwkThumbprint, EmbeddedJWK, jwtVerify } from 'jose';
import { z } from 'zod';

/**
 * DPoP (RFC 9449): the access token is bound to a key the client holds, and
 * each request carries a fresh proof signed with it. A token copied out of a
 * log or a compromised hop is useless without the key.
 *
 * Checked here: the `DPoP` scheme (a plain Bearer is refused), one proof that
 * verifies against the key in its own header, `htm` and `htu` naming this
 * request (`htu` against the deployment's public URL, not whatever host the
 * request arrived on), a recent `iat`, a `jti` not seen before, `ath` naming
 * this token, and the token's `cnf.jkt` naming that key.
 */

/** Asymmetric only: a proof signed with a shared secret proves nothing about who holds it. */
export const DPOP_ALGORITHMS = ['ES256', 'ES384', 'EdDSA', 'RS256', 'PS256'];

/** How far a proof's `iat` may be from now, either way. */
const WINDOW_SECONDS = 60;

/** The `jti`s seen in the last window. */
export type ReplayCache = { firstUse: (jti: string, now: number) => boolean };

/**
 * Held in one process's memory. Behind several instances, pass a
 * `ReplayCache` backed by a shared store so every instance sees each proof.
 */
export function memoryReplayCache(): ReplayCache {
  const seen = new Map<string, number>();

  return {
    firstUse: (jti, now) => {
      for (const [old, at] of seen) {
        if (at < now - 2 * WINDOW_SECONDS) {
          seen.delete(old);
        }
      }

      if (seen.has(jti)) {
        return false;
      }

      seen.set(jti, now);

      return true;
    },
  };
}

const PROOF_CLAIMS = z.object({
  htm: z.string(),
  htu: z.string().refine((htu) => URL.canParse(htu)),
  iat: z.number(),
  jti: z.string().min(1),
  ath: z.string(),
});

const BOUND = z.object({ cnf: z.object({ jkt: z.string() }) });

export type DpopOptions = {
  /** The deployment's public URL: what `htu` must name. */
  publicUrl: URL;
  replay: ReplayCache;
  /** Verifies the access token, as for a Bearer token. */
  verify: (request: Request) => Promise<AuthInfo | Response>;
  resourceMetadataUrl: string;
};

function refusal(description: string, resourceMetadataUrl: string): Response {
  const challenge = `DPoP algs="${DPOP_ALGORITHMS.join(' ')}", error="invalid_dpop_proof", error_description="${description}", resource_metadata="${resourceMetadataUrl}"`;

  return Response.json(
    { error: 'invalid_dpop_proof', error_description: description },
    { status: 401, headers: { 'WWW-Authenticate': challenge } },
  );
}

/** Without query or fragment, as RFC 9449 compares it. */
function bare(url: URL | string): string {
  const parsed = new URL(url);

  return `${parsed.origin}${parsed.pathname}`;
}

async function sha256(text: string): Promise<string> {
  return base64url.encode(
    new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))),
  );
}

type Proof = { claims: z.infer<typeof PROOF_CLAIMS>; jkt: string };

/** The one proof sent, verified against the key in its own header, or why not. */
async function verifiedProof(header: string | null): Promise<Proof | { error: string }> {
  const proofs = (header ?? '').split(',').filter((proof) => proof.trim() !== '');

  if (proofs.length !== 1) {
    return { error: 'Send exactly one DPoP proof.' };
  }

  try {
    const { payload, protectedHeader } = await jwtVerify(proofs[0]?.trim() ?? '', EmbeddedJWK, {
      typ: 'dpop+jwt',
      algorithms: DPOP_ALGORITHMS,
    });

    const claims = PROOF_CLAIMS.safeParse(payload).data;

    return claims === undefined
      ? { error: 'The DPoP proof lacks htm, htu (as a URL), iat, jti or ath.' }
      : { claims, jkt: await calculateJwkThumbprint(protectedHeader.jwk ?? {}) };
  } catch {
    return { error: 'The DPoP proof does not verify.' };
  }
}

/** The request and the token it presents. */
type Presented = { request: Request; token: string };

/** Why a verified proof does not hold for this request and token, if it does not. */
async function mismatch(
  proof: Proof,
  { request, token }: Presented,
  options: DpopOptions,
): Promise<string | undefined> {
  const { claims } = proof;
  const now = Math.floor(Date.now() / 1000);

  if (claims.htm !== request.method || bare(claims.htu) !== bare(options.publicUrl)) {
    return 'The DPoP proof names another request.';
  }

  if (Math.abs(now - claims.iat) > WINDOW_SECONDS || !options.replay.firstUse(claims.jti, now)) {
    return 'The DPoP proof is stale or replayed.';
  }

  return claims.ath === (await sha256(token)) ? undefined : 'The DPoP proof names another token.';
}

/** The token from `Authorization: DPoP <token>`, or nothing for any other scheme. */
function dpopToken(request: Request): string | undefined {
  const [scheme, token, ...rest] = (request.headers.get('authorization') ?? '').split(' ');

  return scheme?.toLowerCase() === 'dpop' && token !== undefined && token !== '' && rest.length === 0
    ? token
    : undefined;
}

/** A DPoP-bound token and its proof, checked; the verified token, or the refusal. */
export async function verifyDpop(request: Request, options: DpopOptions): Promise<AuthInfo | Response> {
  const token = dpopToken(request);

  if (token === undefined) {
    return refusal(
      'This server requires a DPoP-bound token: Authorization: DPoP <token>.',
      options.resourceMetadataUrl,
    );
  }

  const proof = await verifiedProof(request.headers.get('dpop'));
  const problem = 'error' in proof ? proof.error : await mismatch(proof, { request, token }, options);

  if (problem !== undefined || 'error' in proof) {
    return refusal(problem ?? 'The DPoP proof does not verify.', options.resourceMetadataUrl);
  }

  // The bearer check reads the token the usual way; its body is not needed for that.
  const headers = new Headers(request.headers);

  headers.set('authorization', `Bearer ${token}`);

  const auth = await options.verify(new Request(request.url, { method: request.method, headers }));

  if (auth instanceof Response) {
    return auth;
  }

  const bound = BOUND.safeParse(auth.extra?.['claims']).data?.cnf.jkt;

  return bound === proof.jkt
    ? auth
    : refusal('The token is not bound to the key that signed this proof.', options.resourceMetadataUrl);
}
