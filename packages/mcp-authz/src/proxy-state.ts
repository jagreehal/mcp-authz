import { jwtVerify, SignJWT } from 'jose';
import { z } from 'zod';
import type { Principal } from './policy';
import { PARSED_OBJECT } from 'mcp-contract';
import type { ParsedJson } from 'mcp-contract';
import type { TrustedMcpRoute } from './routing';

/**
 * The `requestState` a proxy hands the client in place of the upstream's.
 *
 * A request that needs more input (an elicitation, a file upload) comes back
 * as an `input_required` or `upload_required` result carrying `requestState`,
 * and the client sends the same request again with it. The client can write
 * anything there, so the proxy seals what the upstream sent to the caller,
 * the exact call and the approval already given, and opens the seal on the
 * retry. The upstream only ever sees state it issued, for the call it issued
 * it for, from the person it issued it to, and the person who approved the
 * call is not asked again for each round.
 */

/** What a sealed state carries. */
export type Resumed = {
  /** The upstream's own `requestState`, when it sent one. */
  state?: string;
  /** Who approved the call on an earlier round. */
  approvedBy?: string;
};

export type StateSeal = {
  seal(resumed: Resumed, call: SealedCall): Promise<string>;
  /** The state, or why it cannot be used for this call. */
  open(token: string, call: SealedCall): Promise<{ ok: true; resumed: Resumed } | { ok: false; why: string }>;
};

/** The caller and request a state belongs to. */
export type SealedCall = { principal: Pick<Principal, 'issuer' | 'sub'>; route: TrustedMcpRoute };

/** How long a client has to come back with the input asked for. */
const STATE_TTL = '30m';

const CLAIMS = z.object({ st: z.string().optional(), by: z.string().optional(), call: z.string() });

/**
 * The method whose answers the proxy reads whole, and so can seal. A prompt or
 * a resource streams through unread, and its `requestState` passes as the
 * upstream wrote it.
 */
const RESUMABLE = 'tools/call';

/**
 * A seal under `key`, or under a key made for this process when none is given:
 * a state sealed by one instance then opens only on that instance.
 */
export function stateSeal(key: string | undefined, audience: string): StateSeal {
  if (key !== undefined && key.length < 32) {
    throw new Error('requestStateKey must be at least 32 characters.');
  }

  const secret =
    key === undefined ? crypto.getRandomValues(new Uint8Array(32)) : new TextEncoder().encode(key);

  return {
    async seal({ state, approvedBy }, call) {
      return new SignJWT({ st: state, by: approvedBy, call: await callDigest(call) })
        .setProtectedHeader({ alg: 'HS256' })
        .setAudience(audience)
        .setExpirationTime(STATE_TTL)
        .sign(secret);
    },
    async open(token, call) {
      let payload: unknown;

      try {
        ({ payload } = await jwtVerify(token, secret, { algorithms: ['HS256'], audience }));
      } catch {
        return { ok: false, why: 'its requestState was not issued here, or has expired' };
      }

      const claims = CLAIMS.safeParse(payload).data;

      if (claims === undefined || claims.call !== (await callDigest(call))) {
        return { ok: false, why: 'its requestState was issued for another caller or another request' };
      }

      const resumed: Resumed = {};

      if (claims.st !== undefined) {
        resumed.state = claims.st;
      }

      if (claims.by !== undefined) {
        resumed.approvedBy = claims.by;
      }

      return { ok: true, resumed };
    },
  };
}

const PARAMS = z.object({ params: PARSED_OBJECT });

/** The fields of a retry that change between rounds: everything else must match the first. */
const PER_ROUND = new Set(['requestState', 'inputResponses', '_meta']);

/** Who asks, and the method and params they ask with, as one digest that does not depend on key order. */
async function callDigest({ principal, route }: SealedCall): Promise<string> {
  const params = PARAMS.safeParse(route.body).data?.params ?? {};
  const kept = Object.fromEntries(Object.entries(params).filter(([field]) => !PER_ROUND.has(field)));
  const text = JSON.stringify([principal.issuer, principal.sub, route.method, sorted(kept)]);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));

  return btoa(String.fromCodePoint(...new Uint8Array(digest)));
}

/** The value with every object's keys in order, so two spellings of one request digest alike. */
function sorted(value: ParsedJson): ParsedJson {
  if (Array.isArray(value)) {
    return value.map((item) => sorted(item));
  }

  const object = JSON.isRawJSON(value) ? undefined : PARSED_OBJECT.safeParse(value).data;

  return object === undefined
    ? value
    : Object.fromEntries(
        Object.entries(object)
          .toSorted(([a], [b]) => (a < b ? -1 : 1))
          .map(([key, inner]) => [key, sorted(inner)]),
      );
}

const RETRY = z.object({ params: z.object({ requestState: z.string() }).loose() }).loose();

/** The `requestState` a retry carries, or `undefined` on a first request. */
export function retriedState(route: TrustedMcpRoute): string | undefined {
  return route.method === RESUMABLE ? RETRY.safeParse(route.body).data?.params.requestState : undefined;
}

/** The request again, carrying the upstream's own state, or none, in place of the sealed one. */
export function unsealedRequest(request: Request, route: TrustedMcpRoute, resumed: Resumed): Request {
  const { params, ...rest } = RETRY.parse(route.body);
  const { requestState: _sealed, ...kept } = params;

  const body = {
    ...rest,
    params: resumed.state === undefined ? kept : { ...kept, requestState: resumed.state },
  };

  const headers = new Headers(request.headers);

  headers.delete('content-length');

  return new Request(request, { method: 'POST', headers, body: JSON.stringify(body) });
}

/** A result that asks the client to come back, read as the state it carries, if any. */
export const ASKS_AGAIN = z
  .union([
    z.object({ requestState: z.string() }),
    z.object({ resultType: z.enum(['input_required', 'upload_required']), requestState: z.undefined() }),
  ])
  .transform(({ requestState }): Resumed => (requestState === undefined ? {} : { state: requestState }));
