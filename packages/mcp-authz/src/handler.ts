import {
  createMcpHandler,
  getOAuthProtectedResourceMetadataUrl,
  oauthMetadataResponse,
  requireBearerAuth,
} from '@modelcontextprotocol/server';
import type {
  AuthInfo,
  McpHandlerRequestOptions,
  McpServer,
  OAuthMetadata,
  OAuthTokenVerifier,
} from '@modelcontextprotocol/server';
import { AccessDeniedError } from './identity';
import type { Identity } from './identity';
import { emitDecision, permissionForRoute, policyDenied, principalLabel, runScopedGate } from './ladder';
import type { AuthorizationDecisionSink, ScopedPreflight } from './ladder';
import { reconcile } from './policy';
import type { Policy, Principal } from './policy';
import type { TrustedMcpRoute } from './routing';
import { scopesForCapability } from './scopes';
import type { CapabilityScopeMap, ToolScopeMap } from './scopes';
import { verifierFor } from './verifier';
import { z } from 'zod';
import type { VerifierOptions } from './verifier';
import { warn } from './warn';

/** Where the resolved per-request context rides from the gate to the factory. */
const CONTEXT_KEY = 'mcp-authz.context';

/** The JSON-RPC error body the SDK sends when it refuses a protocol version. */
const LegacyRefusal = z.looseObject({ error: z.looseObject({ message: z.string() }) });

/** What `createPrincipal` builds, checked because an `authorize` callback may build its own. */
const CreatedPrincipal = z.object({
  issuer: z.string(),
  sub: z.string(),
  // Optional, and absent for an opaque token whose introspection response
  // carries no email. Demanding one here would refuse every such caller with a
  // 500 that names the authorizer rather than the missing claim.
  email: z.string().optional(),
  roles: z.array(z.string()),
  permissions: z.array(z.string()),
  can: z.function(),
});

const OAUTH_SCOPE_TOKEN = /^[\u0021\u0023-\u005B\u005D-\u007E]+$/;

export type { AuthorizationDecisionEvent, AuthorizationDecisionSink } from './ladder';

/**
 * An MCP Streamable HTTP resource server (2026-07-28) with
 * each person's own Google login in front of a per-request server factory.
 *
 * Three parties, and it matters which does what:
 *
 *   Claude          runs the OAuth flow and presents a bearer token
 *   your AS         registers Claude (CIMD preferred; DCR deprecated), logs
 *                   the human in with Google, and mints a token bound to
 *                   THIS server's URL
 *   this file       verifies that token, maps the identity to context, and
 *                   builds a server for that request
 *
 * We are a resource server and nothing more.
 */

export type McpFetchOptions<TContext, P extends string = string> = {
  /** This server's public URL, e.g. `https://mcp.acme.com/mcp`. */
  resourceServerUrl: URL;
  /** RFC 8414 metadata for the authorization server in front of us. */
  oauthMetadata: OAuthMetadata;
  /**
   * Token verification. The SDK verifies no tokens of its own, so this is the
   * security boundary, but every field has a sound default.
   *
   * `issuer` and `resource` come from `oauthMetadata.issuer` and
   * `resourceServerUrl`, which is what they have to be: a verifier trusting a
   * different issuer, or checking the audience against a URL this server does
   * not answer on, refuses every valid token and says only "invalid token".
   * `jwksUri` comes from `oauthMetadata.jwks_uri` when discovery supplied it,
   * so this whole block is optional.
   */
  verifier?: Partial<VerifierOptions>;
  /**
   * Bring any SDK-compatible verifier, including RFC 7662 introspection for
   * opaque tokens. Mutually exclusive with the built-in `verifier` options.
   */
  tokenVerifier?: OAuthTokenVerifier;
  /** Map a custom verifier's AuthInfo into the identity consumed by policy. */
  identityFromAuth?: (auth: AuthInfo) => Identity;
  /**
   * Baseline scopes every request must carry. Keep it to one small scope
   * (`mcp` by default); use `scopesForRequest` for per-tool step-up.
   */
  requiredScopes?: Array<string>;
  /** All scopes advertised in protected-resource metadata. */
  supportedScopes?: Array<string>;
  /** Declarative per-tool step-up. Mutually exclusive with `scopesForRequest`. */
  toolScopes?: ToolScopeMap;
  /** Tools, prompts and resource URIs mapped to scope requirements. */
  capabilityScopes?: CapabilityScopeMap;
  /**
   * Map a request to the scopes it needs. The second argument is the trusted,
   * body-validated and Base64-decoded MCP route; use it instead of reading raw
   * `Mcp-Method` / `Mcp-Name` values yourself. Returning more than the token
   * holds produces HTTP 403 with actionable `insufficient_scope` step-up.
   *
   * Omit to demand only `requiredScopes` on every call.
   */
  scopesForRequest?: (request: Request, route: TrustedMcpRoute) => Array<string>;
  /**
   * Who may connect and what they may do. Supply this and the per-request
   * context is the `Principal`; a caller matching no rule is refused.
   *
   * Paired with a `toolServer`, the tools' permissions are reconciled against
   * the policy at startup, so a tool no role can reach fails the boot rather
   * than sitting there looking live.
   */
  policy?: Policy<P>;
  /**
   * Async alternative to `policy`, for roles and permissions stored in an IdP,
   * database or policy service. Return a principal with `createPrincipal`.
   */
  authorize?: (identity: Identity) => Promise<Principal<P>> | Principal<P>;
  /** Awaited access-decision sink. A rejection fails closed. */
  onDecision?: AuthorizationDecisionSink;
  /**
   * Names this deployment on every event it emits.
   *
   * Set the same value here and in `server(...)`, or a dashboard reading both
   * cannot tell that a refusal and a call came from the same place.
   */
  emitter?: string;
  /**
   * After auth: map the verified identity to backend context, or throw
   * `AccessDeniedError` for an actionable 403. Omit to use `policy` alone.
   *
   * Supply both when the context needs more than the principal — a tenant, a
   * connection, a downstream credential. The policy still runs first and still
   * refuses anyone it grants nothing, so this enriches the context rather than
   * taking over the decision, and the boot-time reconciliation stays honest.
   */
  resolve?: (identity: Identity, principal: Principal<P> | undefined) => Promise<TContext> | TContext;
  /** Per-request MCP server factory. `toolServer` builds one from a tool set. */
  createServer: ((context: TContext) => McpServer) & {
    /** Tool name to required permission, when the factory knows its own tools. */
    permissions?: ReadonlyMap<string, string>;
    /** Protocol route to permission, used to distinguish policy denial from scope step-up. */
    routePermissions?: ReadonlyMap<string, string>;
    /** Every registration a concrete request name reaches, so overlapping ones are all enforced. */
    routesFor?: (
      kind: 'tool' | 'prompt' | 'resource',
      name: string,
    ) => ReadonlyArray<{ routeName: string; permission: string }>;
    /** Resolve exact and templated protocol routes to their declared permission. */
    permissionForRoute?: (kind: 'tool' | 'prompt' | 'resource', name: string) => string | undefined;
  };
  /**
   * The same map, when your own factory wraps a `toolServer` and hides it —
   * which a richer `TContext` than the principal forces you to do. Pass
   * `toolServer(...).permissions` here and the boot-time check still runs.
   */
  permissions?: ReadonlyMap<string, string>;
  /** Key under `authInfo.extra` for the resolved context. */
  contextExtraKey?: string;
  /** Health check path. Defaults to `/health`. */
  healthPath?: string;
  /** Reject 2025-era requests by default; opt in only when legacy clients are required. */
  legacy?: 'reject' | 'stateless';
  /**
   * Cap on the body read that names the capability. Defaults to 1 MiB; over it
   * is a 413. The read happens after the bearer gate, so the cap bounds an
   * authenticated caller rather than anyone who can reach the port.
   */
  maxRequestBytes?: number;
};

/**
 * With a `policy`, the principal reaching `resolve` is never undefined: the
 * policy ran first and already refused anyone it grants nothing. Saying so here
 * saves every caller the same non-null assertion.
 */
export function createMcpFetch<TContext = Principal<string>, P extends string = string>(
  options: Omit<McpFetchOptions<TContext, P>, 'policy' | 'authorize' | 'resolve'> & {
    policy: Policy<P>;
    authorize?: never;
    resolve?: (identity: Identity, principal: Principal<P>) => Promise<TContext> | TContext;
  },
): (request: Request) => Promise<Response>;
export function createMcpFetch<TContext = Principal<string>, P extends string = string>(
  options: Omit<McpFetchOptions<TContext, P>, 'policy' | 'authorize' | 'resolve'> & {
    policy?: never;
    authorize: (identity: Identity) => Promise<Principal<P>> | Principal<P>;
    resolve?: (identity: Identity, principal: Principal<P>) => Promise<TContext> | TContext;
  },
): (request: Request) => Promise<Response>;
export function createMcpFetch<TContext = Principal<string>, P extends string = string>(
  options: Omit<McpFetchOptions<TContext, P>, 'policy' | 'authorize' | 'resolve'> & {
    policy?: never;
    authorize?: never;
    resolve: (identity: Identity, principal: undefined) => Promise<TContext> | TContext;
  },
): (request: Request) => Promise<Response>;
export function createMcpFetch<TContext = Principal<string>, P extends string = string>(
  options: ImplementationOptions<TContext, P>,
) {
  const {
    resourceServerUrl,
    oauthMetadata,
    requiredScopes = ['mcp'],
    emitter,
    contextExtraKey = CONTEXT_KEY,
    healthPath = '/health',
    legacy = 'reject',
    maxRequestBytes = 1_048_576,
  } = options;

  const routes: FactoryRoutes = {
    permissions: options.createServer.permissions,
    routePermissions: options.createServer.routePermissions,
    routesFor: options.createServer.routesFor,
    permissionForRoute: options.createServer.permissionForRoute,
  };

  const scopeMap = checkedScopeMap({ ...options, requiredScopes });
  checkScopedRoutes(scopeMap, routes);
  checkAuthorizers(options);

  // Drift between the policy and the tools, caught before the first request
  // rather than by whoever eventually notices the gap. Runs whenever both are
  // present: needing a richer context is no reason to lose the check.
  const required = options.permissions ?? routes.permissions;
  checkDrift(options.policy, required);

  const authorize = authorizerFor(options);
  const enrichIdentity = enricherFor(options);

  const { tokenVerifier, mapIdentity } = verifierFor({
    oauthMetadata,
    resourceServerUrl,
    verifier: options.verifier,
    tokenVerifier: options.tokenVerifier,
    identityFromAuth: options.identityFromAuth,
  });

  const resourceMetadataUrl = getOAuthProtectedResourceMetadataUrl(resourceServerUrl);

  const metadataOptions = {
    oauthMetadata,
    resourceServerUrl,
    scopesSupported: advertisedScopes(requiredScopes, options.supportedScopes, scopeMap),
  };

  const health = healthReport(options, required);
  const contexts = new WeakMap<AuthInfo, Context<TContext, P>>();

  const mcp = createMcpHandler(
    (ctx) => {
      const context = ctx.authInfo === undefined ? undefined : contexts.get(ctx.authInfo);

      if (context === undefined) {
        throw new Error('Request reached the MCP factory with no resolved context.');
      }

      return options.createServer(context);
    },
    { legacy },
  );

  const scoped = scopeMap !== undefined || options.scopesForRequest !== undefined;
  const routed = (routes.permissionForRoute ?? routes.routePermissions) !== undefined;

  // A read carries a URI, and an exact resource and a template can both
  // cover it. The SDK runs the exact one whatever the registration order,
  // so rather than guess, every match has to be satisfied: each scope is
  // demanded and the first unmet permission is the one reported, as the
  // proxy does for an upstream it cannot see into.
  const resourceRoutes = (route: TrustedMcpRoute) =>
    route.method === 'resources/read' && route.name !== undefined && route.name !== ''
      ? (routes.routesFor?.('resource', route.name) ?? [])
      : [];

  const resolveCapabilityScopes = (route: TrustedMcpRoute) => {
    const matches = resourceRoutes(route);

    if (matches.length === 0 || scopeMap === undefined) {
      return undefined;
    }

    return [
      ...new Set(
        matches.flatMap((match) =>
          scopesForCapability(
            { method: route.method, name: match.routeName },
            scopeMap,
            requiredScopes[0] ?? 'mcp',
          ),
        ),
      ),
    ];
  };

  const permissionResolver = (principal: PermissionCheck | undefined) => (route: TrustedMcpRoute) => {
    const matches = resourceRoutes(route);

    if (matches.length === 0) {
      return permissionForRoute(routes.permissionForRoute, routes.routePermissions, route);
    }

    return (
      matches.find((match) => principal !== undefined && !principal.can(match.permission)) ?? matches[0]
    )?.permission;
  };

  const answer = async (request: Request, authInfo: AuthInfo, preflight: ScopedPreflight | undefined) => {
    const requestOptions: McpHandlerRequestOptions = { authInfo };

    if (preflight !== undefined) {
      requestOptions.parsedBody = preflight.body;
    }

    const response = await mcp.fetch(request, requestOptions);

    return legacy === 'reject' ? explainLegacyRefusal(response) : response;
  };

  return async function mcpFetch(request: Request): Promise<Response> {
    const metadata = oauthMetadataResponse(request, metadataOptions);

    if (metadata) {
      return metadata;
    }

    const { pathname } = new URL(request.url);

    if (pathname === healthPath) {
      return Response.json(health);
    }

    if (pathname !== resourceServerUrl.pathname) {
      return noEndpoint(pathname, resourceServerUrl);
    }

    // Authenticate at the baseline first. Nothing below reads the body until a
    // valid token has proved somebody is entitled to make this process work,
    // and the per-capability scope is checked after the gate anyway.
    const gate = requireBearerAuth({
      verifier: tokenVerifier,
      requiredScopes,
      resourceMetadataUrl,
    });

    const auth: AuthInfo | Response = await gate(request);

    if (auth instanceof Response) {
      return auth;
    }

    const caller = await orDenied(async () => {
      const identity = mapIdentity(auth);

      return { identity, principal: await authorize(identity) };
    });

    if (caller instanceof Response) {
      return caller;
    }

    const { identity, principal } = caller;

    const gateResult = await runScopedGate({
      request,
      auth,
      principal: byName(principal),
      maxRequestBytes,
      requiredScopes,
      scoped,
      routed,
      scopeMap,
      resolveCapabilityScopes,
      scopesForRequest: options.scopesForRequest,
      resolvePermission: permissionResolver(principal),
      onDecision: options.onDecision,
      emitter: emitter === '' ? undefined : emitter,
      resourceMetadataUrl,
    });

    if (!gateResult.ok) {
      return gateResult.response;
    }

    const context = await orDenied(async () => enrichIdentity(identity, principal));

    if (context instanceof Response) {
      return context;
    }

    const authInfo = { ...auth, extra: { ...auth.extra, [contextExtraKey]: context } };

    if (context !== undefined) {
      contexts.set(authInfo, context);
    }

    return answer(request, authInfo, gateResult.preflight);
  };
}

/** The factory's routing metadata, without the factory. */
type FactoryRoutes = Omit<McpFetchOptions<never, string>['createServer'], never>;

/** What reaches the factory: the resolved context, or the principal itself when nothing resolves one. */
type Context<TContext, P extends string> = TContext | Principal<P>;

/**
 * What the implementation sees. Method syntax, so each overload's narrower
 * `resolve` and factory are assignable to it: `resolve` is handed the
 * principal it has, and the factory the principal when no `resolve` runs.
 */
type ImplementationOptions<TContext, P extends string> = Omit<
  McpFetchOptions<TContext, P>,
  'resolve' | 'createServer'
> & {
  resolve?(identity: Identity, principal: Principal<P> | undefined): Promise<TContext> | TContext;
  createServer(context: Context<TContext, P>): McpServer;
} & { createServer: FactoryRoutes };

/** Asks about any permission name, the way a route's registration states it. */
type PermissionCheck = { can(permission: string): boolean };

/** The principal, asked about a route's permission by the name its registration states. */
function byName<P extends string>(principal: Principal<P> | undefined): Principal | undefined {
  if (principal === undefined) {
    return undefined;
  }

  const check: PermissionCheck = principal;

  return { ...principal, can: (permission) => check.can(permission) };
}

type ScopeSettings = Pick<
  McpFetchOptions<never, string>,
  'supportedScopes' | 'toolScopes' | 'capabilityScopes' | 'scopesForRequest'
> & { requiredScopes: Array<string> };

/** The declarative scope map, once every scope in it and around it is a valid one. */
function checkedScopeMap(settings: ScopeSettings): ToolScopeMap | undefined {
  const { requiredScopes, toolScopes, capabilityScopes } = settings;

  if (toolScopes !== undefined && capabilityScopes !== undefined) {
    throw new Error('Pass either `toolScopes` or `capabilityScopes`, not both.');
  }

  checkScopeTokens('requiredScopes', requiredScopes);
  checkScopeTokens('supportedScopes', settings.supportedScopes ?? []);

  const scopeMap = capabilityScopes ?? toolScopes;

  if (scopeMap === undefined) {
    return undefined;
  }

  if (settings.scopesForRequest !== undefined) {
    throw new Error('Pass a declarative scope map or `scopesForRequest`, not both.');
  }

  if (requiredScopes.length === 0) {
    throw new Error('A declarative scope map needs at least one baseline scope.');
  }

  checkScopeEntries(scopeMap);

  return scopeMap;
}

function checkScopeEntries(scopeMap: ToolScopeMap): void {
  for (const [key, scopes] of Object.entries(scopeMap)) {
    const list = [scopes].flat();

    if (list.length === 0) {
      throw new Error(`Scope map key '${key}' needs at least one scope.`);
    }

    if (list.some((scope) => !OAUTH_SCOPE_TOKEN.test(scope))) {
      throw new Error(`Scope map key '${key}' has an invalid scope.`);
    }
  }
}

function checkScopeTokens(setting: string, scopes: ReadonlyArray<string>): void {
  const invalid = scopes.find((scope) => !OAUTH_SCOPE_TOKEN.test(scope));

  if (invalid !== undefined) {
    throw new Error(`${setting} has an invalid scope: '${invalid}'.`);
  }
}

/** Each scope map key names one capability, once, and one the server registers. */
function checkScopedRoutes(scopeMap: ToolScopeMap | undefined, routes: FactoryRoutes): void {
  if (routes.permissionForRoute === undefined && routes.routePermissions === undefined) {
    scopeRoutesOf(scopeMap);

    return;
  }

  for (const { key, route } of scopeRoutesOf(scopeMap)) {
    const permission =
      routes.permissionForRoute?.(route.kind, route.name) ??
      routes.routePermissions?.get(`${route.kind}:${route.name}`);

    if (permission === undefined) {
      throw new Error(`Scope map key '${key}' names no registered capability.`);
    }
  }
}

/** Each key with the capability it names, refusing a map that names one twice. */
function scopeRoutesOf(scopeMap: ToolScopeMap | undefined): Array<{ key: string; route: ScopeRoute }> {
  const scopeRoutes = Object.keys(scopeMap ?? {}).map((key) => ({ key, route: routeFromScopeKey(key) }));
  const named = new Set<string>();

  for (const { route } of scopeRoutes) {
    const canonical = `${route.kind}:${route.name}`;

    if (named.has(canonical)) {
      throw new Error(`Scope map names ${route.kind} '${route.name}' more than once.`);
    }

    named.add(canonical);
  }

  return scopeRoutes;
}

function advertisedScopes(
  requiredScopes: ReadonlyArray<string>,
  supportedScopes: ReadonlyArray<string> | undefined,
  scopeMap: ToolScopeMap | undefined,
): Array<string> {
  return [
    ...new Set([
      ...requiredScopes,
      ...(supportedScopes ?? []),
      ...Object.values(scopeMap ?? {}).flatMap((scope) => [scope].flat()),
    ]),
  ];
}

function checkAuthorizers<TContext, P extends string>(options: ImplementationOptions<TContext, P>): void {
  if (options.policy !== undefined && options.authorize !== undefined) {
    throw new Error('Pass either `policy` or `authorize`, not both.');
  }

  if (options.policy === undefined && options.authorize === undefined && options.resolve === undefined) {
    throw new Error('createMcpFetch needs a `policy`, `authorize`, or `resolve`.');
  }
}

function checkDrift<P extends string>(
  policy: Policy<P> | undefined,
  required: ReadonlyMap<string, string> | undefined,
): void {
  if (policy === undefined || required === undefined) {
    return;
  }

  const { error, warning } = reconcile(policy.roles, required);

  if (warning !== undefined && warning !== '') {
    warn(warning);
  }

  if (error !== undefined && error !== '') {
    throw new Error(error);
  }
}

/**
 * Counts, not names. This answers the operator's question — did my policy
 * load, and does it match the tools — without handing an unauthenticated
 * scanner a map of the server.
 */
function healthReport<TContext, P extends string>(
  options: ImplementationOptions<TContext, P>,
  required: ReadonlyMap<string, string> | undefined,
) {
  return {
    ok: true,
    resource: options.resourceServerUrl.href,
    authorization: authorizationSummary(options),
    capabilities: required?.size ?? 'not declared',
  };
}

function authorizationSummary<TContext, P extends string>(options: ImplementationOptions<TContext, P>) {
  const { policy } = options;

  if (policy !== undefined) {
    const granted = new Set([...policy.roles.values()].flat());

    return { mode: 'policy', roles: policy.roles.size, permissions: granted.size };
  }

  return { mode: options.authorize === undefined ? 'resolver' : 'authorizer' };
}

/** The caller's principal, or undefined in resolver mode, where `resolve` decides alone. */
function authorizerFor<TContext, P extends string>(options: ImplementationOptions<TContext, P>) {
  const { policy, authorize: authorizer, onDecision, emitter } = options;

  return async (identity: Identity): Promise<Principal<P> | undefined> => {
    let principal: Principal<P>;

    if (policy !== undefined) {
      principal = policy(identity);
    } else if (authorizer === undefined) {
      return undefined;
    } else {
      principal = await authorizer(identity);
    }

    if (!isPrincipal(principal)) {
      throw new Error(
        'The authorizer returned an invalid principal. Use `createPrincipal` to construct one.',
      );
    }

    if (principal.permissions.length === 0) {
      await emitDecision(onDecision, principal, { decision: 'deny', reason: 'not_permitted', emitter });
      throw AccessDeniedError.notPermitted(principalLabel(principal));
    }

    return principal;
  };
}

/** The context the factory gets: `resolve`'s, or the principal when there is no `resolve`. */
function enricherFor<TContext, P extends string>(options: ImplementationOptions<TContext, P>) {
  const { policy, authorize, onDecision, emitter } = options;

  return async (
    identity: Identity,
    principal: Principal<P> | undefined,
  ): Promise<Context<TContext, P> | undefined> => {
    if (policy === undefined && authorize === undefined) {
      return options.resolve?.(identity, undefined);
    }

    try {
      const context = options.resolve === undefined ? principal : await options.resolve(identity, principal);
      await emitDecision(onDecision, principal, { decision: 'allow', emitter });

      return context;
    } catch (error) {
      if (error instanceof AccessDeniedError) {
        await emitDecision(onDecision, principal, { decision: 'deny', reason: error.reason, emitter });
      }

      throw error;
    }
  };
}

/** The value `run` resolves to, or the 403 an `AccessDeniedError` from it calls for. */
async function orDenied<T>(run: () => Promise<T>): Promise<T | Response> {
  try {
    return await run();
  } catch (error) {
    if (error instanceof AccessDeniedError) {
      return policyDenied(error);
    }

    throw error;
  }
}

/**
 * The first-run mistake: a connector pointed at the host, or at a path that
 * does not match the URL tokens are bound to. A bare 404 sends people looking
 * at their client.
 */
function noEndpoint(pathname: string, resourceServerUrl: URL): Response {
  return new Response(
    `No MCP endpoint at ${pathname}. This server answers on ${resourceServerUrl.pathname}, ` +
      `which is also the audience its tokens must carry.\n`,
    { status: 404, headers: { 'Content-Type': 'text/plain' } },
  );
}

/**
 * Say what to do about the refusal every new deployment meets first.
 *
 * `legacy: 'reject'` is strict on purpose, but no MCP client shipping today can
 * satisfy it: they all still open with the `initialize` handshake that 2026-07-28
 * removed. So the first connection anybody makes fails with a bare protocol
 * error that does not mention that a setting exists, let alone which one. The
 * refusal stands; it just stops being a riddle.
 */
async function explainLegacyRefusal(response: Response): Promise<Response> {
  if (response.ok) {
    return response;
  }

  const body = await response.clone().text();

  if (!body.includes('Unsupported protocol version')) {
    return response;
  }

  let parsed: unknown;

  try {
    parsed = JSON.parse(body);
  } catch {
    return response;
  }

  const refusal = LegacyRefusal.safeParse(parsed);

  if (!refusal.success) {
    return response;
  }

  const payload = refusal.data;
  payload.error.message +=
    ". No MCP client currently ships without the initialize handshake, so this refuses every client available today. Set legacy: 'stateless' to serve them.";

  return Response.json(payload, { status: response.status, headers: response.headers });
}

type ScopeRoute = { kind: 'tool' | 'prompt' | 'resource'; name: string };

function routeFromScopeKey(key: string): ScopeRoute {
  for (const kind of ['tool', 'prompt', 'resource'] as const) {
    const prefix = `${kind}:`;

    if (key.startsWith(prefix)) {
      return { kind, name: key.slice(prefix.length) };
    }
  }

  return { kind: 'tool', name: key };
}

function isPrincipal<P extends string>(value: Principal<P>): boolean {
  return CreatedPrincipal.safeParse(value).success;
}
