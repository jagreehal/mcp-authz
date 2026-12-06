/**
 * The rungs both enforcement locations share: classify a request, price the
 * capability it names, then step up its scope.
 *
 * **Every rung here has to say which side's assumptions it encodes.** The two
 * callers are not symmetric, and where they differ is where the security bugs
 * live. `createMcpFetch` has the SDK downstream of it, so it can be lenient
 * with a request it cannot classify and let the SDK refuse it a second way.
 * `createMcpProxy` has nothing downstream that re-checks anything, and forwards
 * on a service credential that outranks the caller, so the same leniency hands
 * an upstream a call nobody priced. That difference is `strictClassification`,
 * and it was a header-smuggling hole before it was an option.
 *
 * The same shape has surfaced twice more: a resource is named by label in a
 * permission map and by URI on the wire, and a listing filter that cannot read
 * a response has to withhold it rather than pass it on. A shared rung that
 * silently picks one caller's default is the risk, not the sharing.
 */
import {
  bearerAuthChallengeResponse,
  isJsonContentType,
  OAuthError,
  OAuthErrorCode,
} from '@modelcontextprotocol/server';
import type { AuthInfo } from '@modelcontextprotocol/server';
import { AccessDeniedError } from './identity';
import type { Principal } from './policy';
import { emitDecision, policyDenied, principalLabel } from './decision';
import type { AuthorizationDecisionSink } from './decision';
import { classifyScopedRequest, requestId, routeFromBody } from './routing';
import type { RejectedMcpRoute, RequestBody, TrustedMcpRoute } from './routing';
import { scopesForCapability } from './scopes';
import type { CapabilityScopeMap } from './scopes';
import { readCappedBody } from './upstream';

export type ScopedPreflight = {
  body: RequestBody;
  route: TrustedMcpRoute;
  /**
   * Whether the 2026 routing headers were present and agreed with the body.
   *
   * False means the route was read from the body alone. That is enough to price
   * a capability, because the body is what the server will act on, but not
   * enough to choose a scope: a scope decision has to be defensible against a
   * caller who chose the headers, so it demands the cross-checked form.
   */
  headersValidated: boolean;
};

export type ScopedGateResult = { ok: true; preflight?: ScopedPreflight } | { ok: false; response: Response };

/** Bare name for a tool, `prompt:`/`resource:` prefixed for the rest — same as `gate()`. */
export function capabilityLabel(kind: 'tool' | 'prompt' | 'resource', name: string): string {
  return kind === 'tool' ? name : `${kind}:${name}`;
}

export function permissionForRoute(
  resolver: ((kind: 'tool' | 'prompt' | 'resource', name: string) => string | undefined) | undefined,
  permissions: ReadonlyMap<string, string> | undefined,
  route: TrustedMcpRoute,
): string | undefined {
  const { name } = route;
  const kind = capabilityKind(route.method);

  if (name === undefined || name === '' || kind === undefined) {
    return undefined;
  }

  return resolver?.(kind, name) ?? permissions?.get(`${kind}:${name}`);
}

/** The kind of capability a method invokes, or `undefined` for one that invokes none. */
function capabilityKind(method: string): 'tool' | 'prompt' | 'resource' | undefined {
  switch (method) {
    case 'tools/call': {
      return 'tool';
    }

    case 'prompts/get': {
      return 'prompt';
    }

    case 'resources/read': {
      return 'resource';
    }

    default: {
      return undefined;
    }
  }
}

/**
 * A resource is named by URI on the wire and by label in a permission map, so
 * the two cannot be looked up in the same table. Each entry knows the URIs its
 * label covers, whether that is one address or a template's worth.
 */
export type ResourceIndex<P extends string = string> = ReadonlyArray<{
  label: string;
  permission: P;
  matches: (uri: string) => boolean;
}>;

/**
 * Resolve a permission from a flat map whose tool keys are bare names.
 *
 * `tools/call` and `prompts/get` carry the capability's name, which is what the
 * map is keyed by. `resources/read` carries a URI instead — `cases://case/C1`,
 * never `case` — so it is answered from the resource index rather than by
 * looking up a name the request never sent.
 */
export function permissionForFlatMap<P extends string>(
  permissions: ReadonlyMap<string, P>,
  route: TrustedMcpRoute,
  {
    resources = [],
    can = () => true,
  }: { resources?: ResourceIndex<P>; can?: (permission: P) => boolean } = {},
): P | undefined {
  const { name } = route;

  if (name === undefined || name === '') {
    return undefined;
  }

  if (route.method === 'tools/call') {
    return permissions.get(name) ?? permissions.get(`tool:${name}`);
  }

  if (route.method === 'prompts/get') {
    return permissions.get(`prompt:${name}`);
  }

  return route.method === 'resources/read' ? resourcePermission(name, resources, can) : undefined;
}

function resourcePermission<P extends string>(
  uri: string,
  resources: ResourceIndex<P>,
  can: (permission: P) => boolean,
): P | undefined {
  // Patterns can overlap, and which registration an upstream routes a URI to is
  // its business, not something to guess from the order of a permission map. So
  // every pattern that covers this URI has to be satisfied: report the first
  // one the caller fails, and only then the first one at all.
  const matches = resources.filter((entry) => entry.matches(uri));

  if (matches.length === 0) {
    return undefined;
  }

  return (matches.find((entry) => !can(entry.permission)) ?? matches[0])?.permission;
}

export type ScopedGateOptions<P extends string> = {
  request: Request;
  auth: AuthInfo;
  /** Absent in resolver mode, where the resolver decides access for itself. */
  principal: Principal<P> | undefined;
  maxRequestBytes: number;
  requiredScopes: Array<string>;
  scoped: boolean;
  routed: boolean;
  /**
   * Whether a request this cannot classify is refused here.
   *
   * `createMcpFetch` passes `false`: the SDK sits downstream and stays the
   * authority on a malformed or legacy request, which it would otherwise refuse
   * a second way, with a different error. A proxy passes `true`, because
   * nothing downstream is trusted to check anything — a request whose routing
   * inputs cannot be validated cannot be authorized either, and forwarding it
   * on a service credential would hand the upstream a call this never priced.
   */
  strictClassification?: boolean;
  scopeMap?: CapabilityScopeMap;
  /**
   * The capability scopes a route demands, when a plain key lookup cannot find
   * them.
   *
   * A `resources/read` carries one concrete URI; a scope map is keyed by the
   * resource as registered, which may be a template or a label. Comparing the
   * two as strings is a step-up that silently never fires, so the caller that
   * knows the registrations resolves it — and where several registrations cover
   * one URI, it returns what all of them ask for.
   */
  resolveCapabilityScopes?: (route: TrustedMcpRoute) => Array<string> | undefined;
  scopesForRequest?: (request: Request, route: TrustedMcpRoute) => Array<string>;
  resolvePermission: (route: TrustedMcpRoute) => P | undefined;
  onDecision?: AuthorizationDecisionSink;
  /** Names this deployment on the decisions this rung emits. */
  emitter?: string;
  resourceMetadataUrl: string;
};

export async function runScopedGate<P extends string>(
  options: ScopedGateOptions<P>,
): Promise<ScopedGateResult> {
  const { auth, principal, scoped } = options;
  const preflight = await gatePreflight(options);

  if (preflight instanceof Response) {
    return { ok: false, response: preflight };
  }

  // No principal means resolver mode, where the caller resolves its own context
  // and `authz()` enforces at registration instead. There is nothing to ask
  // here, so this rung is skipped rather than crashed through.
  const denied =
    preflight === undefined || principal === undefined
      ? undefined
      : await policyRefusal(options, { preflight, principal });

  if (denied !== undefined) {
    return { ok: false, response: denied };
  }

  // Permission before scope, so an unpermitted caller is never prompted through
  // a step-up for an action the policy will refuse anyway.
  const scopes =
    preflight !== undefined && scoped ? capabilityScopes(options, preflight) : options.requiredScopes;

  const missingScopes = scopes.filter((scope) => !auth.scopes.includes(scope));

  if (missingScopes.length > 0) {
    return {
      ok: false,
      response: bearerAuthChallengeResponse(
        new OAuthError(OAuthErrorCode.InsufficientScope, 'Insufficient scope'),
        { requiredScopes: scopes, resourceMetadataUrl: options.resourceMetadataUrl },
      ),
    };
  }

  const passed: ScopedGateResult = { ok: true };

  if (preflight !== undefined) {
    passed.preflight = preflight;
  }

  return passed;
}

/**
 * The classified request a gate decides on, the refusal it ends in, or
 * `undefined` when there is nothing to classify or a lenient gate lets an
 * unclassifiable request through.
 */
async function gatePreflight<P extends string>(
  options: ScopedGateOptions<P>,
): Promise<ScopedPreflight | Response | undefined> {
  const { scoped, strictClassification = false } = options;

  // One classification serves both remaining checks, because both are about a
  // named capability. Its routing inputs go through the 2026 body-header
  // validation ladder, so a dishonest `Mcp-Name` or `Mcp-Method` can neither
  // talk its way into a cheaper scope nor into another capability's permission.
  //
  // Only a POST carries a body to check the headers against. Anything else is
  // held to the baseline rather than to what its unvalidated headers claim.
  const classified = classifies(options)
    ? await preflightScopedRequest(options.request, options.maxRequestBytes)
    : undefined;

  if (classified instanceof Response) {
    return scoped || strictClassification ? classified : undefined;
  }

  // A scope is chosen from the capability's name, so it may only be chosen from
  // a name the headers and the body agree on. Pricing a permission has no such
  // requirement: it reads the body, which is what the server will act on.
  if (scoped && classified !== undefined && !classified.headersValidated) {
    return protocolError(400, {
      code: -32_020,
      message: 'Per-capability scopes require a 2026-07-28 request with matching MCP routing headers.',
      id: requestId(classified.body),
    });
  }

  return classified;
}

function classifies<P extends string>({ request, scoped, routed }: ScopedGateOptions<P>): boolean {
  return (scoped || routed) && request.method.toUpperCase() === 'POST';
}

/** The refusal for a route the principal's policy does not permit, or `undefined` when it does. */
async function policyRefusal<P extends string>(
  options: ScopedGateOptions<P>,
  { preflight, principal }: { preflight: ScopedPreflight; principal: Principal<P> },
): Promise<Response | undefined> {
  const routePermission = options.resolvePermission(preflight.route);

  if (routePermission === undefined || routePermission === '' || principal.can(routePermission)) {
    return undefined;
  }

  await emitDecision(options.onDecision, principal, {
    decision: 'deny',
    reason: 'policy_denied',
    emitter: options.emitter,
  });

  return policyDenied(
    AccessDeniedError.notPermitted(principalLabel(principal), `the permission '${routePermission}'`),
  );
}

/** Every scope a capability call needs: the baseline and whatever the capability adds. */
function capabilityScopes<P extends string>(
  options: ScopedGateOptions<P>,
  preflight: ScopedPreflight,
): Array<string> {
  const { requiredScopes, scopeMap } = options;

  if (scopeMap === undefined) {
    if (options.scopesForRequest === undefined) {
      throw new Error('A scoped gate needs a scopeMap or scopesForRequest.');
    }

    return options.scopesForRequest(options.request, preflight.route);
  }

  const added =
    options.resolveCapabilityScopes?.(preflight.route) ??
    scopesForCapability(preflight.route, scopeMap, requiredScopes[0] ?? 'mcp');

  return [...new Set([...requiredScopes, ...added])];
}

export async function preflightScopedRequest(
  request: Request,
  maxBytes: number,
): Promise<ScopedPreflight | Response> {
  // The capability is named in the body, not trustworthily in a header, so
  // deciding either its scope or its permission means reading it. The bearer
  // gate has already run by the time this does, so the cap bounds an
  // authenticated caller rather than anyone who can reach the port.
  if (!isJsonContentType(request.headers.get('content-type'))) {
    return protocolError(415, {
      code: -32_000,
      message: 'Per-capability scopes require an application/json body.',
    });
  }

  const raw = await readCapped(request, maxBytes);

  if (raw === undefined) {
    return protocolError(413, { code: -32_000, message: `Request body exceeds the ${maxBytes} byte limit.` });
  }

  let body;

  try {
    // Exact, so an integer past 2^53 is priced and checked as the upstream will
    // read the bytes forwarded to it, not as JavaScript would round it.
    body = parseChecked(raw);
  } catch {
    return protocolError(400, { code: -32_700, message: 'Parse error: the request body is not valid JSON' });
  }

  // Authorized as this parser reads it, acted on as the upstream's reads it:
  // a repeated key is where those two can disagree about what is being asked.
  if (hasDuplicateKey(raw)) {
    return protocolError(400, {
      code: -32_600,
      message: 'Invalid Request: the body repeats a key, which parsers resolve differently.',
      id: requestId(body),
    });
  }

  const route = classifyScopedRequest(request, body);

  // A rejection means the headers and the body disagree. That is never a
  // request to reason about further — one of the two is lying about what it
  // does, and neither answer can be trusted over the other.
  if (route.kind === 'reject') {
    return protocolError(route.httpStatus, route);
  }

  if (route.kind !== 'modern') {
    const derived = routeFromBody(body);

    return derived === undefined
      ? protocolError(400, {
          code: -32_600,
          message: 'Invalid Request: no JSON-RPC method to route on.',
          id: requestId(body),
        })
      : { body, route: derived, headersValidated: false };
  }

  return { body, route, headersValidated: true };
}

/** A JSON-RPC error: what went wrong, and the request it answers when that is known. */
type ProtocolFailure = Pick<RejectedMcpRoute, 'code' | 'message' | 'data'> & { id?: RejectedMcpRoute['id'] };

function protocolError(status: number, { code, message, data, id = null }: ProtocolFailure): Response {
  const error: Pick<RejectedMcpRoute, 'code' | 'message' | 'data'> = { code, message };

  if (data !== undefined) {
    error.data = data;
  }

  return Response.json({ jsonrpc: '2.0', error, id }, { status });
}

/**
 * The request body as text, or `undefined` when it is over the cap.
 *
 * A declared `Content-Length` over the limit is refused without reading
 * anything; the stream itself is then held to the same limit, because the
 * header is the caller's claim rather than a measurement.
 */
async function readCapped(request: Request, maxBytes: number): Promise<string | undefined> {
  const declared = Number(request.headers.get('content-length'));

  if (Number.isFinite(declared) && declared > maxBytes) {
    return undefined;
  }

  return readCappedBody(request.clone().body, maxBytes);
}

export {
  emitDecision,
  policyDenied,
  principalLabel,
  type AuthorizationDecisionEvent,
  type AuthorizationDecisionSink,
} from './decision';

import { hasDuplicateKey, parseChecked } from './strict-json';
