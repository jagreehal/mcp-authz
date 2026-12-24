import type { AuthInfo, OAuthMetadata, OAuthTokenVerifier } from '@modelcontextprotocol/server';
import { PARSED_JSON, PARSED_OBJECT } from 'mcp-contract';
import type { Definition, ParsedJson, SecurityEventSink, SecurityReport } from 'mcp-contract';
import { z } from 'zod';
import type { Identity } from './identity';
import type { AuthorizationDecisionSink } from './ladder';
import type { UpstreamRecord } from './upstream-record';
import type { CapabilityScopeMap } from './scopes';
import type { CompiledPolicy } from './compile';
import { approvalApplies } from './conditions';
import type { Condition } from './conditions';
import type { Requirement } from './prices';
import { createAuthenticator } from './authenticate';
import type { Authenticate } from './authenticate';
import type { Policy } from './policy';
import { requestId } from './routing';
import type { TrustedMcpRoute } from './routing';
import type { UpstreamConfig } from './upstream';
import { verifierFor } from './verifier';
import type { VerifierOptions } from './verifier';
import type { ApprovalSink, AuditErrorSink, AuditEvent, AuditSink } from './tools';
import type { UriEntry } from './resource-uris';
import type { TaskStore } from './proxy-tasks';
import type { StateSeal } from './proxy-state';

const OAUTH_SCOPE_TOKEN = /^[\u0021\u0023-\u005B\u005D-\u007E]+$/;

export type McpProxyOptions<P extends string = string> = {
  /** This proxy's public URL, e.g. `https://mcp.acme.com/mcp`. */
  resourceServerUrl: URL;
  /** RFC 8414 metadata for the authorization server in front of the proxy. */
  oauthMetadata: OAuthMetadata;
  verifier?: Partial<VerifierOptions>;
  tokenVerifier?: OAuthTokenVerifier;
  /**
   * `required`: every token must be DPoP-bound (RFC 9449) and every request
   * carry a fresh proof from its key. A plain Bearer token is refused.
   */
  dpop?: 'required';
  identityFromAuth?: (auth: AuthInfo) => Identity;
  /** URL-only upstream reached with a service credential. */
  upstream: UpstreamConfig<P>;
  /**
   * The policy and the contracts, as `compile()` checked them. Only a
   * successful compile produces one, so a policy that failed its checks cannot
   * be served.
   *
   * The contract is what each capability said to the model when it was
   * recorded. A permission prices a name, and the upstream decides what stands
   * behind it: without the contract, an upstream could keep an approved tool's
   * name and rewrite its description to steer the model, or add an argument to
   * carry data out. With it, a capability whose definition has changed is left
   * out of listings and its invocations are refused until someone records and
   * approves the change.
   */
  compiled: CompiledPolicy<P>;
  /** Which of the compiled policy's servers this proxy fronts. */
  server: string;
  /**
   * Asked before a capability priced with approval runs: always, or when the
   * call's arguments meet one of its `when` conditions. Required when the
   * server has one: the proxy refuses to start otherwise, rather than at the
   * first call that needs a person.
   */
  onApproval?: ApprovalSink;
  /**
   * How long to wait for a person before the answer is no. Defaults to 45s,
   * under the 60s idle timeout most proxies ship with.
   */
  approvalTimeoutMs?: number;
  requiredScopes?: Array<string>;
  supportedScopes?: Array<string>;
  capabilityScopes?: CapabilityScopeMap;
  onDecision?: AuthorizationDecisionSink;
  /**
   * One `attempt` event before each forwarded tool call, prompt get or
   * resource read, then `success` or `failure` under the same `callId`: the
   * `mcp_authz.audit.v1` events embed mode and `mcp-authz/openapi` emit. When
   * the `attempt` write throws, the call does not run and the caller gets a 503.
   */
  onAudit?: AuditSink;
  /** Receives a terminal event the sink refused, for a retry queue or an alert. */
  onAuditError?: AuditErrorSink;
  /**
   * An `mcp_contract.security.v1` event each time the proxy hides a capability or
   * the upstream's instructions because they changed since they were recorded,
   * withholds a tool answer that breaks its outputSchema, or flags one as
   * addressed to the model. Not awaited: a sink that throws is logged, and the
   * request goes on.
   */
  onSecurityEvent?: SecurityEventSink;
  /** Names this deployment on every event it emits. See `McpFetchOptions`. */
  emitter?: string;
  healthPath?: string;
  maxRequestBytes?: number;
  /**
   * Who started each task, so a later `tasks/get`, `tasks/update`,
   * `tasks/cancel` or subscription reaches it only for them. Defaults to this
   * process's memory: give every instance of the proxy the same store.
   */
  tasks?: TaskStore;
  /**
   * Signs the `requestState` the proxy hands a client when a call needs more
   * input. At least 32 characters. Defaults to a key made at start-up, which
   * holds while one instance serves a client: give every instance the same key.
   */
  requestStateKey?: string;
};

/** Who may approve a call that waits for a person, how long they have, and which labels wait. */
export type Approvals = {
  /** Labels whose calls wait for a person, with the argument conditions when only some calls do. */
  labels: ReadonlyMap<string, ReadonlyArray<Condition> | undefined>;
  ask: ApprovalSink;
  timeoutMs: number;
};

/** The resource index, with the URI or template each label was registered at. */
export type ProxyResourceIndex<P extends string> = ReadonlyArray<UriEntry & { permission: P }>;

/** Everything a proxy decides once, at construction, and consults on every request. */
export type ProxyContext<P extends string> = {
  options: McpProxyOptions<P>;
  policy: Policy<P>;
  /** Set when a capability on this server waits for a person. */
  approvals: Approvals | undefined;
  bundle: string;
  permissions: ReadonlyMap<string, P>;
  /** Labels some of whose calls need a further permission, judged on their arguments. */
  requirements: ReadonlyMap<string, ReadonlyArray<Requirement<P>>>;
  definitions: ReadonlyMap<string, Definition>;
  /** Priced resources, exact URIs before templates. */
  resources: ProxyResourceIndex<P>;
  /** Resources turned off or never priced: a read one of them covers is refused even when a priced one covers it too. */
  closed: ReadonlyArray<UriEntry>;
  record: UpstreamRecord;
  report: SecurityReport;
  requiredScopes: Array<string>;
  maxRequestBytes: number;
  mapIdentity: (auth: AuthInfo) => Identity;
  resourceMetadataUrl: string;
  /** The incoming request's credentials checked, or a request vouched for inside the deployment. */
  authenticate: Authenticate;
  tasks: TaskStore;
  seal: StateSeal;
};

/** One request as it moves through the steps: its JSON-RPC id, its deadline, and how to end its audit record. */
export type Call = {
  request: Request;
  id: string | number | null;
  deadline: AbortSignal | undefined;
  /** Writes the terminal audit event, once: `success` with no argument, `failure` with the reason, `refused` when a person said no. */
  finish?: (failure?: string, how?: { refused: boolean }) => Promise<void>;
};

/** What the audit log records about one invocation, before its phase and time. */
export type Audited = Omit<AuditEvent, 'type' | 'phase' | 'at'>;

/** A route that names the capability it reaches. */
export type Target = TrustedMcpRoute & { name: string };

/**
 * The check a proxy built from these options makes of each incoming request.
 * A portal in front of several proxies makes it once, at its edge.
 */
export function authenticatorFor(
  options: Pick<
    McpProxyOptions,
    'oauthMetadata' | 'resourceServerUrl' | 'verifier' | 'tokenVerifier' | 'requiredScopes' | 'dpop'
  >,
): Authenticate {
  return authenticatorOf(verifierFor(options).tokenVerifier, options);
}

export function authenticatorOf(
  tokenVerifier: OAuthTokenVerifier,
  options: Pick<McpProxyOptions, 'resourceServerUrl' | 'requiredScopes' | 'dpop'>,
): Authenticate {
  return createAuthenticator({
    tokenVerifier,
    resourceServerUrl: options.resourceServerUrl,
    requiredScopes: [...(options.requiredScopes ?? ['mcp'])],
    dpop: options.dpop,
  });
}

export function validateScopeTokens<P extends string>(
  requiredScopes: Array<string>,
  options: McpProxyOptions<P>,
): void {
  const { supportedScopes, capabilityScopes } = options;

  const invalidRequiredScope = requiredScopes.find((scope) => !OAUTH_SCOPE_TOKEN.test(scope));

  if (invalidRequiredScope !== undefined) {
    throw new Error(`requiredScopes has an invalid scope: '${invalidRequiredScope}'.`);
  }

  const invalidSupportedScope = supportedScopes?.find((scope) => !OAUTH_SCOPE_TOKEN.test(scope));

  if (invalidSupportedScope !== undefined) {
    throw new Error(`supportedScopes has an invalid scope: '${invalidSupportedScope}'.`);
  }

  validateScopeMap(capabilityScopes, requiredScopes);
}

function validateScopeMap(
  capabilityScopes: CapabilityScopeMap | undefined,
  requiredScopes: Array<string>,
): void {
  if (capabilityScopes && requiredScopes.length === 0) {
    throw new Error('A declarative scope map needs at least one baseline scope.');
  }

  for (const [key, scopes] of Object.entries(capabilityScopes ?? {})) {
    const listed = [scopes].flat();

    if (Array.isArray(scopes) && listed.length === 0) {
      throw new Error(`Scope map key '${key}' needs at least one scope.`);
    }

    if (listed.some((scope) => !OAUTH_SCOPE_TOKEN.test(scope))) {
      throw new Error(`Scope map key '${key}' has an invalid scope.`);
    }
  }
}

export function advertisedScopes<P extends string>(
  requiredScopes: Array<string>,
  options: McpProxyOptions<P>,
): Array<string> {
  return [
    ...new Set([
      ...requiredScopes,
      ...(options.supportedScopes ?? []),
      ...Object.values(options.capabilityScopes ?? {}).flatMap((scope) => [scope].flat()),
    ]),
  ];
}

const NON_EMPTY = z.string().min(1);

/** Permission maps reach here from configuration, so their entries are checked rather than trusted. */
export function validatePermissions(permissions: ReadonlyMap<string, string>): void {
  for (const [label, permission] of permissions) {
    if (!NON_EMPTY.safeParse(label).success) {
      throw new Error('permissions keys must be non-empty strings.');
    }

    if (!NON_EMPTY.safeParse(permission).success) {
      throw new Error(`permissions['${label}'] must be a non-empty string.`);
    }
  }
}

export function validateScopes(
  capabilityScopes: CapabilityScopeMap | undefined,
  permissions: ReadonlyMap<string, string>,
): void {
  if (!capabilityScopes) {
    return;
  }

  // `update_case` and `tool:update_case` are the same capability written two
  // ways. Only one of them wins the lookup, so accepting both means the other's
  // scope is silently never asked for — and the one that loses is as likely to
  // be the stricter.
  const named = new Set<string>();

  for (const key of Object.keys(capabilityScopes)) {
    const route = routeFromScopeKey(key);
    const canonical = `${route.kind}:${route.name}`;

    if (named.has(canonical)) {
      throw new Error(`Scope map names ${route.kind} '${route.name}' more than once.`);
    }

    named.add(canonical);
    const label = route.kind === 'tool' ? route.name : canonical;
    const has = permissions.has(label) || (route.kind === 'tool' && permissions.has(`tool:${route.name}`));

    if (!has) {
      throw new Error(`Scope map key '${key}' names no registered capability.`);
    }
  }
}

function routeFromScopeKey(key: string) {
  for (const kind of ['tool', 'prompt', 'resource'] as const) {
    const prefix = `${kind}:`;

    if (key.startsWith(prefix)) {
      return { kind, name: key.slice(prefix.length) };
    }
  }

  return { kind: 'tool' as const, name: key };
}

const ARGUMENTS = z.object({
  method: z.enum(['tools/call', 'prompts/get']),
  params: z.object({ arguments: PARSED_JSON.optional() }),
});

/** The arguments a call carries, as sent. Only a call has any: those a `tasks/update` names are not its task's. */
export function argumentsOf(route: TrustedMcpRoute): ParsedJson | undefined {
  return ARGUMENTS.safeParse(route.body).data?.params.arguments;
}

const INPUT_RESPONSES = z.object({ params: z.object({ inputResponses: PARSED_JSON.optional() }) });

/**
 * The further permissions a call of `label` needs by its own arguments.
 * Arguments a condition cannot read need them too. With no call to judge,
 * every one is needed.
 */
export function requiredBy<P extends string>(
  context: ProxyContext<P>,
  label: string,
  call: TrustedMcpRoute | undefined,
): Array<P> {
  const args = call === undefined ? undefined : PARSED_OBJECT.safeParse(argumentsOf(call)).data;

  return (context.requirements.get(label) ?? []).flatMap((requirement) =>
    call === undefined || approvalApplies(requirement.when, args) ? [requirement.permission] : [],
  );
}

/** The answers a message gives to what the upstream asked for, as sent. */
export function inputResponsesOf(route: TrustedMcpRoute): ParsedJson | undefined {
  return INPUT_RESPONSES.safeParse(route.body).data?.params.inputResponses;
}

/** A JSON-RPC error the client can match to its request. */
export function jsonRpcError(
  status: number,
  error: { code: number; message: string; data?: { reason: string } },
  id: string | number | null,
): Response {
  return Response.json({ jsonrpc: '2.0', id, error }, { status });
}

/** The JSON-RPC id of the request a route came from, when it carried one. */
export function idOf(route: TrustedMcpRoute | undefined): string | number | null {
  return route === undefined ? null : requestId(route.body);
}

export const now = (): string => new Date().toISOString();

export function present(value: string | undefined): value is string {
  return value !== undefined && value !== '';
}
