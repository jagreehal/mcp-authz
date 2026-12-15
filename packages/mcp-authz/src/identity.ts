import { z } from 'zod';

/** A verified claim's value: whatever JSON the token carried. */
export type ClaimValue = z.infer<ReturnType<typeof z.json>>;

/**
 * What the token verifier proved about the caller.
 *
 * Its own file because everything downstream depends on it and nothing it
 * depends on is vendor-specific.
 */
export type Identity = {
  /** Exact token issuer. Stable identity is the pair `(issuer, sub)`. */
  issuer: string;
  /**
   * The token's `sub`. Stable across an email change and across a rename, which
   * is why policy should prefer it for anything durable.
   */
  sub: string;
  /**
   * The verified client (agent) acting for the caller, from `client_id` or
   * `azp`. Set only for an issuer the deployment trusts to vouch for it.
   */
  client?: string;
  /** Email asserted by the issuer, when present. Never a client-supplied header. */
  email?: string;
  /** Whether the verifier proved the email claim. */
  emailVerified: boolean;
  /** Google Workspace domain (the `hd` claim), when the AS passes it through. */
  domain?: string;
  /**
   * The remaining verified claims, so policy can match on groups an IdP already
   * maintains rather than a list somebody has to keep in step by hand.
   */
  claims: Record<string, ClaimValue>;
};

const CLAIM_SCALAR = z.union([z.string(), z.number(), z.boolean(), z.null()]);
const CLAIM_RECORD = z.record(z.string(), z.unknown());

// Checked, not copied: z.record's copy would drop a claim named __proto__.
const CLAIM_OBJECT = z.custom<object>((value) => CLAIM_RECORD.safeParse(value).success);

const CLAIM_MAP = CLAIM_OBJECT.transform((claims): Record<string, ClaimValue> =>
  Object.fromEntries(
    Object.entries(claims).flatMap(([name, value]) => {
      const kept = CLAIM.safeParse(value);

      return kept.success ? [[name, kept.data]] : [];
    }),
  ),
);

// A list keeps its length, so a dotted path into it still finds the same item.
const CLAIM: z.ZodType<ClaimValue> = z.lazy(() =>
  z.union([
    CLAIM_SCALAR,
    z.array(z.unknown()).transform((items) => items.map((item) => CLAIM.safeParse(item).data ?? null)),
    CLAIM_MAP,
  ]),
);

/**
 * Verified claims as JSON, judged one value at a time: a value JSON cannot
 * carry (undefined, a bigint, Infinity) is left out alone, so it never takes
 * the claims beside it, and the deny rules matching them, along with it.
 */
export const VERIFIED_CLAIMS = z.union([
  CLAIM_MAP,
  z.unknown().transform((): Record<string, ClaimValue> => ({})),
]);

/** Why a verified caller was refused. */
export type DenialReason = 'not_permitted' | 'no_credential';

export class AccessDeniedError extends Error {
  readonly email: string;
  readonly reason: DenialReason;

  constructor(email: string, reason: DenialReason, message: string) {
    super(message);
    this.name = 'AccessDeniedError';
    this.email = email;
    this.reason = reason;
  }

  static notPermitted(email: string, policyHint = 'the access policy'): AccessDeniedError {
    return new AccessDeniedError(
      email,
      'not_permitted',
      `${email} matches no rule in ${policyHint}, so they hold no permissions. Ask an administrator to grant them a role.`,
    );
  }

  static noCredential(email: string, credentialHint = 'a backend credential'): AccessDeniedError {
    return new AccessDeniedError(
      email,
      'no_credential',
      `${email} is permitted but has no ${credentialHint}, and no shared account is configured.`,
    );
  }
}
