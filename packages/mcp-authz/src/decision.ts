import type { AccessDeniedError } from './identity';
import { agentOf } from './policy';
import type { Principal } from './policy';

/**
 * The access decision and how it is reported, with nothing protocol-shaped
 * attached.
 *
 * Its own module for the bundle rather than for tidiness: this rides in every
 * enforcement path, while the rest of the ladder is MCP route classification
 * and scope step-up. Left there, an OpenAPI deployment shipped the MCP wire
 * format it never calls.
 */

export type AuthorizationDecisionEvent = {
  /** See `AuditEvent['type']`: same contract, its own shape and version. */
  type: 'mcp_authz.decision.v1';
  issuer: string;
  sub: string;
  email?: string;
  /** See `AuditEvent['domain']`: the nearest thing to an organisation. */
  domain?: string;
  /** See `AuditEvent['client']`. */
  client?: string;
  /** See `AuditEvent['actor']`. */
  actor?: string;
  /** Which deployment emitted this, when you named it. */
  emitter?: string;
  decision: 'allow' | 'deny';
  roles: ReadonlyArray<string>;
  permissions: ReadonlyArray<string>;
  reason?: string;
  at: string;
};

/** Synchronous, or asynchronous and awaited. A synchronous sink's return value is ignored. */
export type AuthorizationDecisionSink =
  ((event: AuthorizationDecisionEvent) => void) | ((event: AuthorizationDecisionEvent) => Promise<void>);

export function policyDenied(error: AccessDeniedError): Response {
  return Response.json(
    { error: 'forbidden', reason: 'policy_denied', error_description: error.message },
    { status: 403 },
  );
}

export async function emitDecision<P extends string>(
  sink: AuthorizationDecisionSink | undefined,
  principal: Principal<P> | undefined,
  { decision, reason, emitter }: { decision: 'allow' | 'deny'; reason?: string; emitter?: string },
): Promise<void> {
  if (!principal) {
    return;
  }

  const event: AuthorizationDecisionEvent = {
    type: 'mcp_authz.decision.v1',
    issuer: principal.issuer,
    sub: principal.sub,
    email: principal.email,
    domain: principal.domain,
    ...agentOf(principal),
    decision,
    roles: principal.roles,
    permissions: principal.permissions,
    at: new Date().toISOString(),
  };

  // An empty emitter or reason is left out, as an absent one is.
  if (emitter !== undefined && emitter !== '') {
    event.emitter = emitter;
  }

  if (reason !== undefined && reason !== '') {
    event.reason = reason;
  }

  await sink?.(event);
}

export function principalLabel(principal: Pick<Principal, 'issuer' | 'sub' | 'email'>): string {
  return principal.email ?? `${principal.issuer}#${principal.sub}`;
}
