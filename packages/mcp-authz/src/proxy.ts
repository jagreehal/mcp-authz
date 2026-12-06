import {
  getOAuthProtectedResourceMetadataUrl,
  oauthMetadataResponse,
  requireBearerAuth,
  UriTemplate,
} from '@modelcontextprotocol/server';
import type { AuthInfo, OAuthMetadata, OAuthTokenVerifier } from '@modelcontextprotocol/server';
import { err, isUnexpectedError, ok, run } from 'awaitly';
import type { AsyncResult } from 'awaitly';
import { z } from 'zod';
import { AccessDeniedError } from './identity';
import type { Identity } from './identity';
import { emitDecision, permissionForFlatMap, policyDenied, principalLabel, runScopedGate } from './ladder';
import type { AuthorizationDecisionSink, ResourceIndex } from './ladder';
import { filterListingResult, isInvocationMethod, isListingMethod, retainListed } from './catalogue';
import { missingDefinitions } from './definitions';
import type { Definition } from './definitions';
import { outputScreened, securityReporter } from './security-event';
import type { SecurityEventSink, SecurityReport } from './security-event';
import { holdToRecord } from './upstream-record';
import type { UpstreamRecord } from './upstream-record';
import { checkArguments, screenResult, withNotice } from './screen';
import { parseChecked, PARSED_JSON, PARSED_OBJECT } from './strict-json';
import type { ParsedJson } from './strict-json';
import { scopesForCapability } from './scopes';
import type { CapabilityScopeMap } from './scopes';
import { reconcile } from './policy';
import type { Policy, Principal } from './policy';
import { requestId } from './routing';
import type { TrustedMcpRoute } from './routing';
import {
  deadlineAfter,
  forwardToUpstream,
  headersForRewrittenBody,
  isEventStream,
  isJsonResponse,
  readCappedBody,
} from './upstream';
import type { UpstreamConfig } from './upstream';
import { verifierFor } from './verifier';
import type { VerifierOptions } from './verifier';
import type { AuditErrorSink, AuditEvent, AuditSink } from './tools';
import { warn } from './warn';

const OAUTH_SCOPE_TOKEN = /^[\u0021\u0023-\u005B\u005D-\u007E]+$/;

export type McpProxyOptions<P extends string = string> = {
  /** This proxy's public URL, e.g. `https://mcp.acme.com/mcp`. */
  resourceServerUrl: URL;
  /** RFC 8414 metadata for the authorization server in front of the proxy. */
  oauthMetadata: OAuthMetadata;
  verifier?: Partial<VerifierOptions>;
  tokenVerifier?: OAuthTokenVerifier;
  identityFromAuth?: (auth: AuthInfo) => Identity;
  /** URL-only upstream reached with a service credential. */
  upstream: UpstreamConfig<P>;
  /** Flat permission map — same labels as `gate()` and `recordCapabilities`. */
  permissions: Readonly<Record<string, P>> | ReadonlyMap<string, P>;
  /**
   * What each priced capability said to the model when it was recorded: the
   * `DEFINITIONS` that `mcp-authz record` writes beside `PERMISSIONS`.
   *
   * A permission prices a name, and the upstream decides what stands behind
   * it. Without this, an upstream could keep an approved tool's name and
   * rewrite its description to steer the model, or add an argument to carry
   * data out, and every caller would be served the new one. With it, a
   * capability whose definition has changed is left out of listings and its
   * invocations are refused until someone re-records and approves the change.
   */
  definitions: Readonly<Record<string, Definition>>;
  /**
   * `resource:<label>` to the URI or URI template it answers on.
   *
   * A listing names a resource; a read names a URI. Only the upstream knows
   * which is which, so the map that prices resources has to carry both.
   * `recordCapabilities` emits this alongside the permission map.
   */
  resourceUris?: Readonly<Record<string, string>>;
  policy: Policy<P>;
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
   * An `mcp_authz.security.v1` event each time the proxy hides a capability or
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
};

/** Everything a proxy decides once, at construction, and consults on every request. */
type ProxyContext<P extends string> = {
  options: McpProxyOptions<P>;
  permissions: ReadonlyMap<string, P>;
  definitions: ReadonlyMap<string, Definition>;
  resources: ProxyResourceIndex<P>;
  record: UpstreamRecord;
  report: SecurityReport;
  requiredScopes: Array<string>;
  maxRequestBytes: number;
  tokenVerifier: OAuthTokenVerifier;
  mapIdentity: (auth: AuthInfo) => Identity;
  resourceMetadataUrl: string;
};

export function createMcpProxy<P extends string = string>(
  options: McpProxyOptions<P>,
): (request: Request) => Promise<Response> {
  const context = prepare(options);
  const steps = proxySteps(context);
  const { upstream } = options;

  const metadataOptions = {
    oauthMetadata: options.oauthMetadata,
    resourceServerUrl: options.resourceServerUrl,
    scopesSupported: advertisedScopes(context.requiredScopes, options),
  };

  const granted = new Set([...options.policy.roles.values()].flat());

  return async function mcpProxy(request: Request): Promise<Response> {
    const early =
      oauthMetadataResponse(request, metadataOptions) ?? answerOffEndpoint(request, context, granted.size);

    if (early !== undefined) {
      return early;
    }

    const call: Call = { request, id: null, deadline: deadlineAfter(upstream.timeoutMs) };

    // Why a forwarded call stopped short: the deadline, the client, or the error itself.
    const stopped = (cause: unknown): string => {
      if (call.deadline?.aborted === true) {
        return `The upstream did not answer within ${upstream.timeoutMs}ms.`;
      }

      if (request.signal.aborted) {
        return 'The client closed the request.';
      }

      return cause instanceof Error ? cause.message : String(cause);
    };

    const result = await run(steps, async (s) => {
      const auth = await s.verify(request);
      const principal = await s.authorize(auth);
      const route = await s.gate(request, auth, principal);
      call.id = idOf(route);
      await s.price(principal, route);
      const upstreamResponse = await s.forward(call, route, principal);
      const answer = await s.filter(upstreamResponse, route, principal);

      // The call ends when the client has the whole answer, not when headers arrive.
      return call.finish ? recordedOnCompletion(answer, call.finish, stopped) : answer;
    });

    if (result.ok) {
      return result.value;
    }

    if (isUnexpectedError(result.error)) {
      return unexpectedFailure(result.error.cause, call, stopped);
    }

    // A refusal is already the response it decided on.
    await call.finish?.(`HTTP ${result.error.status}`);

    return result.error;
  };
}

/** Validate the options, failing at construction on anything that would make a request unsafe to price. */
function prepare<P extends string>(options: McpProxyOptions<P>): ProxyContext<P> {
  const { capabilityScopes, requiredScopes = ['mcp'], maxRequestBytes = 1_048_576 } = options;
  const permissions = toPermissionMap(options.permissions);
  validatePermissions(permissions);
  validateScopes(capabilityScopes, permissions);
  const resources = buildResourceIndex(permissions, options.resourceUris);
  const definitions = new Map(Object.entries(options.definitions));
  const unrecorded = missingDefinitions(permissions.keys(), definitions);

  if (unrecorded.length > 0) {
    throw new Error(
      `These priced capabilities have no recorded definition, so a change to one would go unnoticed:\n` +
        `${unrecorded.map((label) => `  ${label}`).join('\n')}\n\n` +
        'Pass `definitions` from the module `mcp-authz record` writes, re-recording if it predates them.',
    );
  }

  const report = securityReporter(options.onSecurityEvent, options.emitter);
  const record = holdToRecord(definitions, options.upstream, { report });
  validateScopeTokens(requiredScopes, options);
  const { error, warning } = reconcile(options.policy.roles, permissions);

  if (present(warning)) {
    warn(warning);
  }

  if (present(error)) {
    throw new Error(error);
  }

  return {
    options,
    permissions,
    definitions,
    resources,
    record,
    report,
    requiredScopes,
    maxRequestBytes,
    ...verifierFor(options),
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(options.resourceServerUrl),
  };
}

function validateScopeTokens<P extends string>(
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

function advertisedScopes<P extends string>(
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

/** The answer to anything that is not an MCP message on this proxy's endpoint, or `undefined` when it is one. */
function answerOffEndpoint<P extends string>(
  request: Request,
  context: ProxyContext<P>,
  grantedPermissions: number,
): Response | undefined {
  const { resourceServerUrl, healthPath = '/health', policy } = context.options;
  const { pathname } = new URL(request.url);

  if (pathname === healthPath) {
    // Counts, not names, and never the upstream's address. This answers the
    // operator's question — did my policy load, and does it match the tools —
    // without handing an unauthenticated scanner a map of what sits behind.
    return Response.json({
      ok: true,
      mode: 'proxy',
      resource: resourceServerUrl.href,
      authorization: { mode: 'policy', roles: policy.roles.size, permissions: grantedPermissions },
      capabilities: context.permissions.size,
    });
  }

  if (pathname !== resourceServerUrl.pathname) {
    return new Response(
      `No MCP endpoint at ${pathname}. This proxy answers on ${resourceServerUrl.pathname}, ` +
        `which is also the audience its tokens must carry.\n`,
      { status: 404, headers: { 'Content-Type': 'text/plain' } },
    );
  }

  // Every 2026-07-28 message is a POST; GET streams and DELETE sessions are gone.
  if (request.method.toUpperCase() !== 'POST') {
    return new Response('This proxy accepts MCP 2026-07-28 messages, which are all POSTs.\n', {
      status: 405,
      headers: { Allow: 'POST', 'Content-Type': 'text/plain' },
    });
  }

  return undefined;
}

/** A failure no step decided on: the deadline and a departed client are this proxy's to answer, anything else the host's. */
async function unexpectedFailure(
  cause: unknown,
  call: Call,
  stopped: (cause: unknown) => string,
): Promise<Response> {
  await call.finish?.(stopped(cause));

  // The deadline and a departed client are this proxy's own answers, whether
  // they fell on the request or while it read an answer to screen it.
  if (call.deadline?.aborted === true) {
    return jsonRpcError(504, { code: -32_000, message: stopped(cause) }, call.id);
  }

  if (call.request.signal.aborted) {
    return jsonRpcError(499, { code: -32_000, message: stopped(cause) }, call.id);
  }

  // Anything else is an unexpected failure in this process, and belongs to the host's error
  // handling rather than being flattened into a 500 that says nothing.
  throw cause;
}

/**
 * The ladder, named. Each rung answers with what it produced or with the
 * refusal it decided on, and `run` stops at the first refusal — so the order
 * in `createMcpProxy` is the whole authorization story, and a rung cannot be
 * skipped by forgetting to return its answer.
 */
function proxySteps<P extends string>(context: ProxyContext<P>) {
  const { options, permissions, resources, requiredScopes, maxRequestBytes } = context;
  const { capabilityScopes, emitter } = options;

  return {
    /** Baseline OAuth: a valid token for this resource, carrying the baseline scopes. */
    verify: async (request: Request): AsyncResult<AuthInfo, Response> => {
      const answer = await requireBearerAuth({
        verifier: context.tokenVerifier,
        requiredScopes,
        resourceMetadataUrl: context.resourceMetadataUrl,
      })(request);

      return answer instanceof Response ? err(answer) : ok(answer);
    },

    /** Identity to principal. Nothing granted is a refusal, not an empty pass. */
    authorize: async (auth: AuthInfo): AsyncResult<Principal<P>, Response> => {
      let principal: Principal<P>;

      try {
        principal = options.policy(context.mapIdentity(auth));
      } catch (error) {
        if (error instanceof AccessDeniedError) {
          return err(policyDenied(error));
        }

        throw error;
      }

      if (principal.permissions.length === 0) {
        await emitDecision(options.onDecision, principal, {
          decision: 'deny',
          reason: 'not_permitted',
          emitter,
        });

        return err(policyDenied(AccessDeniedError.notPermitted(principalLabel(principal))));
      }

      await emitDecision(options.onDecision, principal, { decision: 'allow', emitter });

      return ok(principal);
    },

    /** Classify, price the named capability, then step up the scope if one is configured. */
    gate: async (
      request: Request,
      auth: AuthInfo,
      principal: Principal<P>,
    ): AsyncResult<TrustedMcpRoute, Response> => {
      const result = await runScopedGate({
        request,
        auth,
        principal,
        maxRequestBytes,
        requiredScopes,
        scoped: Boolean(capabilityScopes),
        routed: true,
        // Nothing downstream re-checks anything, so a request this cannot
        // classify is refused here rather than forwarded on the service
        // credential and left to an upstream that may not look.
        strictClassification: true,
        scopeMap: capabilityScopes,
        resolveCapabilityScopes: (route) => reachedScopes(route, context),
        resolvePermission: (route) =>
          permissionForFlatMap(permissions, route, { resources, can: granting(principal, permissions) }),
        onDecision: options.onDecision,
        resourceMetadataUrl: context.resourceMetadataUrl,
      });

      if (!result.ok) {
        return err(result.response);
      }

      // 2026-07-28 or nothing. A request without validated routing headers is
      // one whose capability only the body names, and this forwards on a
      // credential that outranks the caller; there is no older dialect to keep.
      if (result.preflight?.headersValidated !== true) {
        return err(
          jsonRpcError(
            400,
            {
              code: -32_600,
              message: 'This proxy speaks MCP 2026-07-28: send the Mcp-Method and Mcp-Name routing headers.',
            },
            idOf(result.preflight?.route),
          ),
        );
      }

      return ok(result.preflight.route);
    },

    /** Refuse any method not on the list, and anything unpriced, unpermitted or changed. */
    price: async (principal: Principal<P>, route: TrustedMcpRoute): AsyncResult<undefined, Response> => {
      const denied = await authorizeMessage(context, principal, route);

      return denied ? err(denied) : ok(undefined);
    },

    /** Record the attempt, then swap the caller's credential for the service one and forward. */
    forward: async (
      call: Call,
      route: TrustedMcpRoute,
      principal: Principal<P>,
    ): AsyncResult<Response, Response> => {
      const sink = options.onAudit;
      const audited = sink === undefined ? undefined : auditedCall(route, principal, context);

      if (sink !== undefined && audited !== undefined) {
        try {
          await sink({ type: 'mcp_authz.audit.v1', ...audited, phase: 'attempt', at: now() });
        } catch {
          // An action nobody could record is one that does not happen, as in embed mode.
          return err(
            jsonRpcError(
              503,
              { code: -32_000, message: 'The audit log refused the write, so the call did not run.' },
              call.id,
            ),
          );
        }

        call.finish = terminalAudit(audited, sink, options.onAuditError);
      }

      return ok(
        await forwardToUpstream(call.request, options.upstream, { deadline: call.deadline, principal }),
      );
    },

    /** Hide from a listing what the caller could not have called anyway. */
    filter: async (
      response: Response,
      route: TrustedMcpRoute,
      principal: Principal<P>,
    ): AsyncResult<Response, Response> => {
      const transform = transformFor(route, principal, context);

      if (!transform) {
        return ok(response);
      }

      const { method } = route;

      const rewrite: Rewrite = {
        transform,
        method,
        id: idOf(route),
        // A listing filtered for this caller is theirs alone, whatever the
        // upstream, serving one service account, said about sharing it.
        personal: isListingMethod(method),
        // A tool's answer is held whole to be screened, and answers run larger
        // than catalogues: an export, a file. Bounded all the same.
        maxBytes: method === 'tools/call' ? Math.max(maxRequestBytes, ANSWER_BYTES) : maxRequestBytes,
      };

      if (isEventStream(response)) {
        return ok(filterEventStream(response, rewrite));
      }

      if (isJsonResponse(response)) {
        const filtered = await filterJson(response, rewrite);

        return filtered
          ? ok(filtered)
          : err(
              unfilterable(
                `${method} was over ${rewrite.maxBytes} bytes or not readable as JSON-RPC`,
                rewrite.id,
              ),
            );
      }

      // A catalogue this cannot read is one it cannot hide anything from.
      // Passing it through would serve the full catalogue to everyone the day
      // an upstream changes its content type.
      return err(
        unfilterable(
          `${method} came back as '${response.headers.get('content-type') ?? 'no content type'}'`,
          rewrite.id,
        ),
      );
    },
  };
}

/**
 * The scopes a request asks for through the capabilities it reaches. The map
 * is keyed by label; a read carries a URI. Where several patterns cover one
 * URI, every one of their scopes is demanded, for the same reason every one
 * of their permissions is.
 *
 * A completion and a subscription reach a prompt or resources without
 * invoking them, so they are held to the scopes each reached capability asks
 * for, exactly as a direct request for it would be.
 */
function reachedScopes<P extends string>(
  route: TrustedMcpRoute,
  context: ProxyContext<P>,
): Array<string> | undefined {
  const { capabilityScopes } = context.options;
  const reached = reach(route);

  if (!capabilityScopes || !Array.isArray(reached) || route.method === 'tools/call') {
    return undefined;
  }

  const baseline = context.requiredScopes[0] ?? 'mcp';

  const scopes = reached.flatMap((target) =>
    target.method === 'resources/read'
      ? coveringResources(context.resources, target.name).flatMap((entry) =>
          scopesForCapability(
            { method: target.method, name: entry.label.slice('resource:'.length) },
            capabilityScopes,
            baseline,
          ),
        )
      : scopesForCapability(target, capabilityScopes, baseline),
  );

  return scopes.length > 0 ? [...new Set(scopes)] : undefined;
}

/** How a message's answer is rewritten on its way back, or `undefined` when it passes untouched. */
function transformFor<P extends string>(
  route: TrustedMcpRoute,
  principal: Principal<P>,
  context: ProxyContext<P>,
): Transform | undefined {
  const { method } = route;

  if (isListingMethod(method)) {
    return listingFilter(method, principal, context);
  }

  // The upstream's instructions reach the model as a description does, so
  // they are held to the record the same way.
  if (method === 'server/discover') {
    return (message) => holdInstructions(message, context.record);
  }

  if (method === 'tools/call') {
    return answerScreen(route.name ?? '', context.definitions, context.report);
  }

  return undefined;
}

// The most a screened tool answer may hold.
const ANSWER_BYTES = 16 * 1024 * 1024;

/**
 * What may pass through, method by method. Nothing else does: a method missing
 * here is one nobody decided how to authorize, and forwarding it would run it on
 * the service credential, which outranks every caller.
 *
 * Listings are filtered on the way back, so asking for one needs no permission.
 * Invocations, and the two methods that reach a capability without invoking it,
 * are priced like a call: a completion runs the prompt's or resource's handler,
 * and a subscription reports updates to the resources it names.
 */
const PASS_THROUGH = new Set([
  'server/discover',
  'ping',
  'tools/list',
  'prompts/list',
  'resources/list',
  'resources/templates/list',
  'notifications/cancelled',
  'notifications/progress',
]);

/** A JSON object as it arrived: a JSON-RPC message, or the result one carries. */
const JSON_OBJECT = z.record(z.string(), z.unknown());

type JsonObject = z.infer<typeof JSON_OBJECT>;

function isJsonObject(value: unknown): value is JsonObject {
  return JSON_OBJECT.safeParse(value).success;
}

/**
 * A message rewritten on its way back, or `undefined` when it cannot be read.
 * Returning `message` itself means unchanged, and the bytes that arrived are
 * passed on: re-serializing would round any integer past 2^53. `raw` is the
 * message as it arrived, for a rewrite that must keep every digit.
 */
type Transform = (message: JsonObject, raw: string) => JsonObject | undefined;

/** How one answer is rewritten, and what to say when it cannot be. */
type Rewrite = {
  transform: Transform;
  method: string;
  id: string | number | null;
  /** Filtered for one caller, so no shared cache may keep it. */
  personal: boolean;
  maxBytes: number;
};

/** A route that names the capability it reaches. */
type Target = TrustedMcpRoute & { name: string };

/** Whether a principal holds a permission the proxy's own map priced. */
function granting<P extends string>(
  principal: Principal<P>,
  permissions: ReadonlyMap<string, P>,
): (permission: string) => boolean {
  const priced = new Set<string>(permissions.values());
  const isPriced = (permission: string): permission is P => priced.has(permission);

  return (permission) => isPriced(permission) && principal.can(permission);
}

async function authorizeMessage<P extends string>(
  context: ProxyContext<P>,
  principal: Principal<P>,
  route: TrustedMcpRoute,
): Promise<Response | undefined> {
  if (PASS_THROUGH.has(route.method)) {
    return undefined;
  }

  const { onDecision, emitter } = context.options;

  const refuse = async (because: string): Promise<Response> => {
    await emitDecision(onDecision, principal, {
      decision: 'deny',
      reason: 'policy_denied',
      emitter: present(emitter) ? emitter : undefined,
    });

    return policyDenied(AccessDeniedError.notPermitted(principalLabel(principal), because));
  };

  const reached = reach(route);

  if (reached === undefined) {
    return jsonRpcError(
      400,
      { code: -32_601, message: `Method not found: this proxy does not forward ${route.method}.` },
      idOf(route),
    );
  }

  if (!Array.isArray(reached)) {
    return refuse(reached);
  }

  const can = granting(principal, context.permissions);
  const labels: Array<string> = [];

  for (const target of reached) {
    const priced = priceTarget(target, context, can);

    if (!Array.isArray(priced)) {
      return refuse(priced);
    }

    labels.push(...priced);
  }

  // Priced and permitted, but the definition behind each name has to be the one
  // approved, checked now if it was not checked recently.
  const changed = await context.record.refuse(labels);

  if (present(changed)) {
    return refuse(changed);
  }

  // The arguments a tool takes are part of what was approved.
  const [tool] = reached;

  const wrong =
    route.method === 'tools/call' && tool !== undefined ? wrongArguments(tool, context) : undefined;

  return present(wrong)
    ? jsonRpcError(400, { code: -32_602, message: `Invalid params: ${wrong}` }, idOf(route))
    : undefined;
}

/** The record labels a target reaches when the principal may reach it, or why it may not. */
function priceTarget<P extends string>(
  target: Target,
  context: ProxyContext<P>,
  can: (permission: string) => boolean,
): Array<string> | string {
  if (target.method === 'resources/read') {
    // Every registration covering the URI has to be satisfied, since which
    // one the upstream serves it from is its business.
    const covering = coveringResources(context.resources, target.name);

    if (covering.length === 0) {
      return `the capability '${target.name}' is not priced in the permission map`;
    }

    const denied = covering.find((entry) => !can(entry.permission));

    return denied === undefined
      ? covering.map((entry) => entry.label)
      : `the permission '${denied.permission}'`;
  }

  const permission = permissionForFlatMap(context.permissions, target, { resources: context.resources, can });

  if (permission === undefined) {
    return `the capability '${target.name}' is not priced in the permission map`;
  }

  if (!can(permission)) {
    return `the permission '${permission}'`;
  }

  return target.method === 'tools/call' ? [target.name, `tool:${target.name}`] : [`prompt:${target.name}`];
}

const TOOL_ARGUMENTS = z.object({ params: z.object({ arguments: PARSED_JSON.optional() }) });

/** Why a tool call's arguments do not match its recorded definition, or `undefined` when they do. */
function wrongArguments<P extends string>(tool: Target, context: ProxyContext<P>): string | undefined {
  const definition = context.definitions.get(tool.name) ?? context.definitions.get(`tool:${tool.name}`);

  if (definition === undefined) {
    return undefined;
  }

  const parsed = TOOL_ARGUMENTS.safeParse(tool.body);

  return checkArguments(tool.name, definition, parsed.success ? parsed.data.params.arguments : undefined);
}

const URI_LIST = z.array(z.string());

const COMPLETION_REF = z.object({
  params: z.object({
    ref: z.union([
      z.object({ type: z.literal('ref/prompt'), name: z.string() }),
      z.object({ type: z.literal('ref/resource'), uri: z.string() }),
    ]),
  }),
});

const LISTEN_SUBSCRIPTIONS = z.object({
  params: z.object({ notifications: z.object({ resourceSubscriptions: z.unknown().optional() }) }),
});

/**
 * Each capability a message reaches, as the request that would invoke it
 * directly: a string when the message is malformed, `undefined` for a method
 * this does not forward. Pricing and scopes both start here, so a completion
 * or a subscription is held to everything a direct request would be.
 */
function reach(route: TrustedMcpRoute): Array<Target> | string | undefined {
  if (isInvocationMethod(route.method)) {
    const { name } = route;

    // An invocation that names nothing cannot be priced, so it cannot be allowed.
    return name === undefined || name === ''
      ? `a ${route.method} that names no capability`
      : [{ ...route, name }];
  }

  if (route.method === 'completion/complete') {
    return reachedByCompletion(route);
  }

  if (route.method === 'subscriptions/listen') {
    return reachedBySubscription(route);
  }

  return undefined;
}

function reachedByCompletion(route: TrustedMcpRoute): Array<Target> | string {
  const parsed = COMPLETION_REF.safeParse(route.body);

  if (!parsed.success) {
    return 'a completion/complete whose ref names no prompt or resource';
  }

  const { ref } = parsed.data.params;

  return ref.type === 'ref/prompt'
    ? [{ ...route, method: 'prompts/get', name: ref.name }]
    : [{ ...route, method: 'resources/read', name: ref.uri }];
}

function reachedBySubscription(route: TrustedMcpRoute): Array<Target> | string {
  const listen = LISTEN_SUBSCRIPTIONS.safeParse(route.body);
  const requested = listen.success ? listen.data.params.notifications.resourceSubscriptions : undefined;

  if (requested === undefined) {
    return [];
  }

  const uris = URI_LIST.safeParse(requested);

  return uris.success
    ? uris.data.map((uri) => ({ ...route, method: 'resources/read', name: uri }))
    : 'a subscriptions/listen whose resourceSubscriptions is not a list of URIs';
}

/**
 * Every priced resource covering a URI, since which one the upstream serves it
 * from is its business. A URI still holding a template's braces names that
 * template, as a completion does, and is never read as literal characters some
 * other pattern happens to match.
 */
function coveringResources<P extends string>(
  resources: ProxyResourceIndex<P>,
  uri: string,
): ProxyResourceIndex<P> {
  return resources.filter((entry) => (uri.includes('{') ? entry.pattern === uri : entry.matches(uri)));
}

/** A JSON-RPC error the client can match to its request. */
function jsonRpcError(
  status: number,
  error: { code: number; message: string },
  id: string | number | null,
): Response {
  return Response.json({ jsonrpc: '2.0', id, error }, { status });
}

const now = () => new Date().toISOString();

/** One request as it moves through the steps: its JSON-RPC id, its deadline, and how to end its audit record. */
type Call = {
  request: Request;
  id: string | number | null;
  deadline: AbortSignal | undefined;
  /** Writes the terminal audit event, once: `success` with no argument, `failure` with the reason. */
  finish?: (failure?: string) => Promise<void>;
};

function terminalAudit(
  audited: Omit<AuditEvent, 'type' | 'phase' | 'at'>,
  sink: AuditSink,
  onError: AuditErrorSink | undefined,
): (failure?: string) => Promise<void> {
  const started = performance.now();
  let written = false;

  return async (failure) => {
    if (written) {
      return;
    }

    written = true;

    const event: AuditEvent = {
      type: 'mcp_authz.audit.v1',
      ...audited,
      phase: failure === undefined ? 'success' : 'failure',
      at: now(),
      durationMs: performance.now() - started,
    };

    if (failure !== undefined) {
      event.error = failure;
    }

    await deliver(sink, onError, event);
  };
}

/**
 * The answer with its body watched: the terminal event is written when the
 * client has read it all, when reading it fails, or when the client cancels.
 */
function recordedOnCompletion(
  answer: Response,
  finish: (failure?: string) => Promise<void>,
  stopped: (cause: unknown) => string,
): Response {
  const ending = answer.ok ? undefined : `HTTP ${answer.status}`;

  if (!answer.body) {
    void finish(ending);

    return answer;
  }

  const reader: ReadableStreamDefaultReader<Uint8Array> = answer.body.getReader();

  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await reader.read();

        if (!done) {
          return controller.enqueue(value);
        }

        await finish(ending);
        controller.close();
      } catch (error) {
        await finish(stopped(error));
        controller.error(error);
      }
    },
    async cancel(reason) {
      await finish('The client closed the request.');
      await reader.cancel(reason);
    },
  });

  return new Response(body, {
    status: answer.status,
    statusText: answer.statusText,
    headers: answer.headers,
  });
}

const AUDITED_KIND = { 'tools/call': 'tool', 'prompts/get': 'prompt', 'resources/read': 'resource' } as const;

/**
 * What the audit log records about an invocation, or `undefined` for a method
 * that invokes nothing. A resource read names the first registration covering
 * its URI, and carries the URI itself as `resource`.
 */
function auditedCall<P extends string>(
  route: TrustedMcpRoute,
  principal: Principal<P>,
  context: ProxyContext<P>,
): Omit<AuditEvent, 'type' | 'phase' | 'at'> | undefined {
  const { name } = route;

  if (!isAuditedMethod(route.method) || name === undefined || name === '') {
    return undefined;
  }

  const reading = route.method === 'resources/read';
  const [first] = reading ? coveringResources(context.resources, name) : [];
  const permission = permissionForFlatMap(context.permissions, route, { resources: context.resources });

  if (permission === undefined || (reading && first === undefined)) {
    return undefined;
  }

  const audited: Omit<AuditEvent, 'type' | 'phase' | 'at'> = {
    callId: crypto.randomUUID(),
    issuer: principal.issuer,
    sub: principal.sub,
    kind: AUDITED_KIND[route.method],
    name: first === undefined ? name : first.label.slice('resource:'.length),
    permission,
    decision: 'allow',
  };

  addPresent(audited, { email: principal.email, domain: principal.domain, emitter: context.options.emitter });

  if (reading) {
    audited.resource = name;
  }

  return audited;
}

function isAuditedMethod(method: string): method is keyof typeof AUDITED_KIND {
  return Object.hasOwn(AUDITED_KIND, method);
}

/** Copies each optional field that carries a non-empty value; an empty one is left out, as if never given. */
function addPresent(
  audited: Pick<AuditEvent, 'email' | 'domain' | 'emitter'>,
  fields: Pick<AuditEvent, 'email' | 'domain' | 'emitter'>,
): void {
  for (const key of ['email', 'domain', 'emitter'] as const) {
    const value = fields[key];

    if (present(value)) {
      audited[key] = value;
    }
  }
}

function present(value: string | undefined): value is string {
  return value !== undefined && value !== '';
}

/** A terminal write happens after the call reached its result, so its failure goes to `onAuditError`. */
async function deliver(
  sink: AuditSink,
  onError: AuditErrorSink | undefined,
  event: AuditEvent,
): Promise<void> {
  try {
    await sink(event);
  } catch (error) {
    try {
      await onError?.({ error, event });
    } catch {
      // An observer cannot change the result.
    }
  }
}

const SCREENED_ANSWER = z.object({ result: PARSED_OBJECT });

function isScreenedAnswer(value: ParsedJson): value is z.infer<typeof SCREENED_ANSWER> {
  return SCREENED_ANSWER.safeParse(value).success;
}

/**
 * The result a message carries, rewritten, or the message itself when it carries
 * none: an error reply and a notification pass untouched. `undefined` when it is
 * none of those, or its result is not an object.
 */
function rewriteResult(
  message: JsonObject,
  rewrite: (result: JsonObject) => JsonObject | undefined,
): JsonObject | undefined {
  if (!('result' in message)) {
    return 'error' in message || 'method' in message ? message : undefined;
  }

  return isJsonObject(message.result) ? rewrite(message.result) : undefined;
}

/** Screens a `tools/call` answer against the tool's approved definition. */
function answerScreen(
  tool: string,
  definitions: ReadonlyMap<string, Definition>,
  report: SecurityReport,
): Transform {
  const definition = definitions.get(tool) ?? definitions.get(`tool:${tool}`) ?? {};

  return (message, raw) =>
    rewriteResult(message, () => {
      // Checked as written: a number the plain parse rounded would pass a bound
      // the upstream's own number breaks.
      const checked = parseChecked(raw);

      if (!isScreenedAnswer(checked)) {
        return undefined;
      }

      const screened = screenResult(tool, definition, checked.result);

      if (screened.verdict === 'pass') {
        return message;
      }

      warn(`mcp-authz proxy: ${screened.warning}`);
      report(outputScreened(tool, screened));

      if (screened.verdict === 'withhold') {
        return { ...message, result: screened.result };
      }

      const noticed = withNotice(raw, screened.notice);

      return isJsonObject(noticed) ? noticed : undefined;
    });
}

/** A `server/discover` answer with its instructions held to the record. */
function holdInstructions(message: JsonObject, record: UpstreamRecord): JsonObject | undefined {
  return rewriteResult(message, ({ instructions, ...result }) => {
    const kept = record.instructions(instructions);

    return { ...message, result: kept === undefined ? result : { ...result, instructions: kept } };
  });
}

/** The resource index, with the URI or template each label was registered at. */
type ProxyResourceIndex<P extends string> = ReadonlyArray<ResourceIndex<P>[number] & { pattern: string }>;

/**
 * Match each priced `resource:` label to the URIs it covers.
 *
 * Exact URIs are tried before templates, so a resource registered at its own
 * address is never answered by a template that happens to span it.
 */
function buildResourceIndex<P extends string>(
  permissions: ReadonlyMap<string, P>,
  resourceUris: Readonly<Record<string, string>> | undefined,
): ProxyResourceIndex<P> {
  const exact: Array<{
    label: string;
    permission: P;
    pattern: string;
    matches: (uri: string) => boolean;
  }> = [];

  const templated: typeof exact = [];
  const unpriced: Array<string> = [];

  for (const [label, permission] of permissions) {
    if (!label.startsWith('resource:')) {
      continue;
    }

    const uri = resourceUris?.[label];

    if (uri === undefined) {
      unpriced.push(label);
      continue;
    }

    if (uri.includes('{')) {
      const template = new UriTemplate(uri);
      templated.push({
        label,
        permission,
        pattern: uri,
        matches: (target) => template.match(target) !== null,
      });
    } else {
      exact.push({ label, permission, pattern: uri, matches: (target) => target === uri });
    }
  }

  if (unpriced.length > 0) {
    throw new Error(
      `A proxy authorizes resources/read by URI, and these priced resources carry none:\n` +
        `${unpriced.map((label) => `  ${label}`).join('\n')}\n\n` +
        `Pass \`resourceUris\` mapping each label to its uri or uriTemplate. ` +
        `\`recordCapabilities\` writes one for you; see mcp-authz/testing.`,
    );
  }

  for (const label of Object.keys(resourceUris ?? {})) {
    if (!permissions.has(label)) {
      throw new Error(`resourceUris key '${label}' names no priced capability.`);
    }
  }

  return [...exact, ...templated];
}

/**
 * The filtered response, or `undefined` when the body was over the cap or not
 * readable as JSON-RPC.
 *
 * The body is read once, under the same byte cap the SSE path uses: a catalogue
 * has to be held whole to be filtered, so an upstream that sends an unbounded
 * one would otherwise choose how much memory this spends.
 */
async function filterJson(response: Response, rewrite: Rewrite): Promise<Response | undefined> {
  const raw = await readCappedBody(response.body, rewrite.maxBytes);

  if (raw === undefined) {
    return undefined;
  }

  let payload: unknown;

  try {
    payload = JSON.parse(raw);
  } catch {
    return undefined;
  }

  const filtered = isJsonObject(payload) ? rewrite.transform(payload, raw) : undefined;

  if (filtered === undefined) {
    return undefined;
  }

  const headers = rewrittenHeaders(response, rewrite.personal);

  if (filtered === payload) {
    return new Response(raw, { status: response.status, headers });
  }

  return Response.json(filtered, { status: response.status, headers });
}

/**
 * One JSON-RPC message with its listing filtered, or `undefined` when this
 * cannot tell what the message carries.
 *
 * An error reply and a progress notification carry no catalogue and pass
 * through untouched. Anything unrecognisable does not, because the whole point
 * of reading the body is to know whether a capability is hiding in it.
 */
function listingFilter<P extends string>(
  method: Parameters<typeof filterListingResult>[0],
  principal: Principal<P>,
  context: ProxyContext<P>,
): Transform {
  const { record, permissions } = context;

  return (message) =>
    rewriteResult(message, (result) => ({
      ...message,
      result: {
        ...filterListingResult(
          method,
          retainListed(method, result, (label, item) => record.matches(label, item)),
          { principal, permissions },
        ),
        // Filtered for this caller, so no shared cache may hand it to another.
        cacheScope: 'private',
      },
    }));
}

/**
 * Filter a listing carried over SSE, event by event as it arrives.
 *
 * Streamed rather than buffered: the body is an upstream's to size, and reading
 * it to the end before answering would both hold a catalogue hostage to a slow
 * server and let that server decide how much memory this process spends.
 *
 * Framing is read properly rather than by prefix. `data:` needs no space after
 * it, and one payload may arrive across several `data:` lines that the client
 * rejoins — a filter that only understands `data: ` passes both straight
 * through, which is the whole catalogue, unfiltered.
 */
function filterEventStream(response: Response, rewrite: Rewrite): Response {
  const { method, id, maxBytes: maxEventBytes } = rewrite;
  const decoder = new TextDecoder();
  const encoder = new TextEncoder();
  let buffered = '';
  let started = false;

  /**
   * Where the search for a terminator has already looked, and how many bytes
   * the pending event holds.
   *
   * Both are carried rather than recomputed. Rescanning and re-encoding the
   * whole buffer on every chunk is quadratic in the number of chunks, and an
   * upstream chooses the chunk size: one 900 KB event delivered 64 bytes at a
   * time costs seconds of CPU that way, under the cap, on one connection.
   *
   * Bytes rather than `String.length`, which counts UTF-16 units — for anything
   * outside ASCII that reads a byte cap as up to three times larger.
   */
  let scanned = 0;
  let bufferedBytes = 0;
  // The longest terminator is CRLF twice, so a boundary can straddle a chunk
  // edge by at most three characters. The scan steps back that far and no more.
  const OVERLAP = 3;

  const filterEvent = (block: string): string => {
    const { data, rest } = readFields(block);

    if (data.length === 0) {
      return block;
    }

    let payload: unknown;

    try {
      payload = JSON.parse(data.join('\n'));
    } catch {
      return `event: message\ndata: ${JSON.stringify(
        unfilterableBody(`${method} carried an unreadable event`, id),
      )}`;
    }

    const filtered = isJsonObject(payload) ? rewrite.transform(payload, data.join('\n')) : undefined;

    if (filtered === payload) {
      return block;
    }

    const body = filtered ?? unfilterableBody(`${method} carried an unrecognisable event`, id);

    return [...rest, `data: ${JSON.stringify(body)}`].join('\n');
  };

  const drain = (controller: TransformStreamDefaultController<Uint8Array>): boolean => {
    for (;;) {
      const from = Math.max(0, scanned - OVERLAP);
      const found = EVENT_END.exec(buffered.slice(from));
      const at = found ? from + found.index : -1;
      // A trailing lone CR may be the first half of a CRLF still in flight, so
      // it waits for the next chunk rather than being read as an event's end.
      const incomplete = !found || (buffered.endsWith('\r') && at + found[0].length === buffered.length);

      if (incomplete) {
        scanned = buffered.length;

        return bufferedBytes <= maxEventBytes;
      }

      const block = buffered.slice(0, at);
      // Measured before the event is filtered, not after it is emitted. Checking
      // only the unterminated case makes the cap a question of how the transport
      // happened to split the stream, which is the upstream's choice to make.
      const blockBytes = encoder.encode(block).length;

      if (blockBytes > maxEventBytes) {
        return false;
      }

      const consumed = encoder.encode(buffered.slice(0, at + found[0].length)).length;
      buffered = buffered.slice(at + found[0].length);
      bufferedBytes -= consumed;
      scanned = 0;
      controller.enqueue(encoder.encode(filterEvent(block) + found[0]));
    }
  };

  const stream = new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      let text = decoder.decode(chunk, { stream: true });

      if (!started) {
        started = true;

        // A stream may open with a byte-order mark. Left in place it becomes
        // part of the first field name, so `data:` stops looking like `data:`
        // and the event is passed through unread.
        if (text.startsWith('\uFEFF')) {
          text = text.slice(1);
        }
      }

      buffered += text;
      bufferedBytes += encoder.encode(text).length;

      if (drain(controller)) {
        return;
      }

      // An event with no end is an event this would have to hold entirely to
      // read. Refusing bounds what a broken or hostile upstream can spend here.
      controller.enqueue(
        encoder.encode(
          `event: message\ndata: ${JSON.stringify(
            unfilterableBody(`${method} sent an event over ${maxEventBytes} bytes`, id),
          )}\n\n`,
        ),
      );
      buffered = '';
      bufferedBytes = 0;
      controller.terminate();
    },
    flush(controller) {
      buffered += decoder.decode();

      if (buffered.trim().length === 0) {
        return;
      }

      controller.enqueue(
        encoder.encode(
          bufferedBytes > maxEventBytes
            ? `event: message\ndata: ${JSON.stringify(
                unfilterableBody(`${method} sent an event over ${maxEventBytes} bytes`, id),
              )}\n\n`
            : filterEvent(buffered),
        ),
      );
    },
  });

  return new Response(response.body?.pipeThrough(stream) ?? null, {
    status: response.status,
    headers: rewrittenHeaders(response, rewrite.personal),
  });
}

/**
 * An event's `data` lines, rejoined as the client would, and every other field
 * line kept as it was. Comments are dropped.
 */
function readFields(block: string) {
  const data: Array<string> = [];
  const rest: Array<string> = [];

  // Any of CRLF, LF or a bare CR ends a line (WHATWG server-sent events).
  for (const line of block.split(/\r\n|\n|\r/)) {
    if (line.startsWith(':')) {
      continue;
    }

    const separator = line.indexOf(':');
    const field = separator === -1 ? line : line.slice(0, separator);

    if (field === 'data') {
      const value = separator === -1 ? '' : line.slice(separator + 1);
      data.push(value.startsWith(' ') ? value.slice(1) : value);
    } else if (line.length > 0) {
      rest.push(line);
    }
  }

  return { data, rest };
}

/**
 * Headers for a body this rewrote. A personal one may be cached by the caller
 * alone, and validators the upstream computed over its own body would vouch
 * for bytes this did not send.
 */
function rewrittenHeaders(response: Response, personal: boolean): Headers {
  const headers = headersForRewrittenBody(response);
  headers.delete('etag');
  headers.delete('last-modified');
  headers.delete('expires');

  if (personal) {
    headers.set('cache-control', 'private, no-store');
  }

  return headers;
}

/**
 * Two line terminators, which is what ends an event.
 *
 * Each may independently be CRLF, LF or a bare CR, so the nine combinations all
 * count — an upstream is under no obligation to be consistent between the two.
 * A lone CR only counts when no LF follows, or a single CRLF would decompose
 * into two terminators and every line would look like the end of an event.
 */
const LINE_END = String.raw`(?:\r\n|\r(?!\n)|\n)`;
const EVENT_END = new RegExp(LINE_END + LINE_END);

/**
 * A refusal the client can match to what it asked.
 *
 * An error carrying `id: null` answers no pending request, so a client is
 * entitled to ignore it — and then waits on a listing that will never arrive for
 * as long as the stream stays open. The id comes from the request body this
 * already validated.
 */
function unfilterableBody(because: string, id: string | number | null = null) {
  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32_010, message: `Bad Gateway: this catalogue could not be filtered — ${because}.` },
  };
}

/** The JSON-RPC id of the request a route came from, when it carried one. */
function idOf(route: TrustedMcpRoute | undefined): string | number | null {
  return route === undefined ? null : requestId(route.body);
}

/**
 * A catalogue withheld.
 *
 * Absence from a listing is not the security boundary — naming a hidden
 * capability is still refused — but a listing served unfiltered hands every
 * caller the map, so an unreadable one fails closed rather than through.
 */
function unfilterable(because: string, id: string | number | null = null): Response {
  return Response.json(unfilterableBody(because, id), { status: 502 });
}

function toPermissionMap<P extends string>(
  permissions: Readonly<Record<string, P>> | ReadonlyMap<string, P>,
): Map<string, P> {
  return isPermissionMap(permissions) ? new Map(permissions) : new Map(Object.entries(permissions));
}

function isPermissionMap<P extends string>(
  permissions: Readonly<Record<string, P>> | ReadonlyMap<string, P>,
): permissions is ReadonlyMap<string, P> {
  return permissions instanceof Map;
}

const NON_EMPTY = z.string().min(1);

/** Permission maps reach here from configuration, so their entries are checked rather than trusted. */
function validatePermissions(permissions: ReadonlyMap<string, string>): void {
  for (const [label, permission] of permissions) {
    if (!NON_EMPTY.safeParse(label).success) {
      throw new Error('permissions keys must be non-empty strings.');
    }

    if (!NON_EMPTY.safeParse(permission).success) {
      throw new Error(`permissions['${label}'] must be a non-empty string.`);
    }
  }
}

function validateScopes(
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
