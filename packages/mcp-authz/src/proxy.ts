import { getOAuthProtectedResourceMetadataUrl, oauthMetadataResponse } from '@modelcontextprotocol/server';
import type { AuthInfo } from '@modelcontextprotocol/server';
import { err, isUnexpectedError, ok, run } from 'awaitly';
import type { AsyncResult } from 'awaitly';
import { checkArguments, securityReporter } from 'mcp-contract';
import { z } from 'zod';
import { AccessDeniedError } from './identity';
import { emitDecision, permissionForFlatMap, policyDenied, principalLabel, runScopedGate } from './ladder';
import { isInvocationMethod } from './catalogue';
import { holdToRecord } from './upstream-record';
import { scopesForCapability } from './scopes';
import { isCompiled } from './compile';
import type { CompiledCapability, CompiledServer } from './compile';
import type { Condition } from './conditions';
import type { Principal } from './policy';
import type { TrustedMcpRoute } from './routing';
import { credentialFor, deadlineAfter, forwardToUpstream } from './upstream';
import type { UpstreamCredential } from './upstream';
import { verifierFor } from './verifier';
import { APPROVAL_TIMEOUT_MS } from './tools';
import { uriEntry, coveringResources } from './resource-uris';
import type { UriEntry } from './resource-uris';
import {
  advertisedScopes,
  argumentsOf,
  authenticatorOf,
  idOf,
  jsonRpcError,
  present,
  validatePermissions,
  validateScopes,
  validateScopeTokens,
} from './proxy-context';
import type {
  Approvals,
  Audited,
  Call,
  McpProxyOptions,
  ProxyContext,
  ProxyResourceIndex,
  Target,
} from './proxy-context';
import { auditedCall, recordAttempt, recordedOnCompletion } from './proxy-audit';
import { approval } from './proxy-approval';
import { rewriteAnswer } from './proxy-rewrite';
import type { Answered } from './proxy-rewrite';

export { authenticatorFor } from './proxy-context';
export type { McpProxyOptions } from './proxy-context';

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

  const granted = new Set([...context.policy.roles.values()].flat());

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
      // Resolved once: the contract is checked against what the upstream shows the credential the call goes on.
      const credential = await credentialFor(upstream, principal, { token: auth.token });
      await s.price(principal, route, credential);
      const audited = await s.audit(call, route, principal);
      await s.approve(call, route, audited);
      const upstreamResponse = await s.forward(call, credential);
      const answer = await s.rewrite(upstreamResponse, { route, principal, credential });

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
export function prepare<P extends string>(options: McpProxyOptions<P>): ProxyContext<P> {
  const { capabilityScopes, requiredScopes = ['mcp'], maxRequestBytes = 1_048_576 } = options;

  if (!isCompiled(options.compiled)) {
    throw new Error(
      'createMcpProxy serves only a policy compile() produced: pass the value of a successful compile.',
    );
  }

  const served = options.compiled.servers.get(options.server);

  if (served === undefined) {
    throw new Error(
      `The compiled policy has no server '${options.server}'. It has: ${[...options.compiled.servers.keys()].join(', ') || 'none'}.`,
    );
  }

  const { permissions, approvals, closed, resources } = pricesOf(served);

  validatePermissions(permissions);
  validateScopes(capabilityScopes, permissions);
  const definitions = new Map(served.contract);
  const report = securityReporter(options.onSecurityEvent, options.emitter);
  const record = holdToRecord(definitions, options.upstream, { report });
  validateScopeTokens(requiredScopes, options);
  const { tokenVerifier, mapIdentity } = verifierFor(options);

  return {
    options,
    policy: options.compiled.policy,
    approvals: approvalsOf(approvals, options),
    bundle: options.compiled.provenance.bundleDigest,
    permissions,
    definitions,
    resources,
    closed,
    record,
    report,
    requiredScopes,
    maxRequestBytes,
    mapIdentity,
    resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(options.resourceServerUrl),
    authenticate: authenticatorOf(tokenVerifier, { ...options, requiredScopes }),
  };
}

/** Who answers for the labels that wait for a person; a server with such labels and no one to ask does not start. */
function approvalsOf<P extends string>(
  labels: Approvals['labels'],
  options: McpProxyOptions<P>,
): Approvals | undefined {
  if (labels.size === 0) {
    return undefined;
  }

  const { onApproval, approvalTimeoutMs = APPROVAL_TIMEOUT_MS } = options;

  if (onApproval === undefined) {
    throw new Error(
      `MCP approval is not configured: on '${options.server}', ${[...labels.keys()].join(', ')} require approval, and no onApproval was given.`,
    );
  }

  return { labels, ask: onApproval, timeoutMs: approvalTimeoutMs };
}

/** What the proxy enforces on one server: each reachable label's permission, which need a person, and each resource's URI. */
function pricesOf<P extends string>(served: CompiledServer<P>) {
  const permissions = new Map<string, P>();
  // Each label that needs a person, and the conditions on its arguments when only some calls do.
  const approvals = new Map<string, ReadonlyArray<Condition> | undefined>();
  const resources: Array<UriEntry & { permission: P }> = [];
  // Resources nobody may read: a URI one of them covers stays refused, whatever else covers it.
  const closed: Array<UriEntry> = [];
  const unlocated: Array<string> = [];

  for (const capability of served.capabilities.values()) {
    const { price, label } = capability;
    const entry = uriEntry(capability);

    if (price === 'unassigned' || price === 'off') {
      closed.push(...(entry === undefined ? [] : [entry]));
      continue;
    }

    permissions.set(label, price.permission);

    if (price.approval) {
      approvals.set(label, price.when);
    }

    if (entry !== undefined) {
      resources.push({ ...entry, permission: price.permission });
    } else if (isResource(capability)) {
      unlocated.push(label);
    }
  }

  return { permissions, approvals, closed, resources: resourceIndex(resources, unlocated) };
}

function isResource(capability: CompiledCapability<string>): boolean {
  return capability.kind === 'resource' || capability.kind === 'resource-template';
}

/**
 * The priced resources in the order they are tried: exact URIs before
 * templates, so a resource registered at its own address is never answered by
 * a template that happens to span it.
 */
function resourceIndex<P extends string>(
  resources: ReadonlyArray<UriEntry & { permission: P }>,
  unlocated: ReadonlyArray<string>,
): ProxyResourceIndex<P> {
  if (unlocated.length > 0) {
    throw new Error(
      `A proxy authorizes resources/read by URI, and these priced resources carry none:\n` +
        `${unlocated.map((label) => `  ${label}`).join('\n')}\n\n` +
        'Their recorded definitions carry no uri or uriTemplate. Record the server again with mcp-contract record.',
    );
  }

  return [...resources.filter((entry) => !entry.template), ...resources.filter((entry) => entry.template)];
}

/** The answer to anything that is not an MCP message on this proxy's endpoint, or `undefined` when it is one. */
function answerOffEndpoint<P extends string>(
  request: Request,
  context: ProxyContext<P>,
  grantedPermissions: number,
): Response | undefined {
  const { resourceServerUrl, healthPath = '/health' } = context.options;
  const { policy } = context;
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
      const answer = await context.authenticate(request);

      return answer instanceof Response ? err(answer) : ok(answer);
    },

    /** Identity to principal. Nothing granted is a refusal, not an empty pass. */
    authorize: async (auth: AuthInfo): AsyncResult<Principal<P>, Response> => {
      let principal: Principal<P>;

      try {
        principal = context.policy(context.mapIdentity(auth));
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
    price: async (
      principal: Principal<P>,
      route: TrustedMcpRoute,
      credential: UpstreamCredential,
    ): AsyncResult<undefined, Response> => {
      const denied = await authorizeMessage(context, { principal, credential }, route);

      return denied ? err(denied) : ok(undefined);
    },

    /** Name the call for the audit log, and record the attempt when a sink is configured. */
    audit: async (
      call: Call,
      route: TrustedMcpRoute,
      principal: Principal<P>,
    ): AsyncResult<Audited | undefined, Response> => {
      const audited = auditedCall(route, principal, context);
      const refused = await recordAttempt(call, audited, options);

      return refused.ok ? ok(audited) : refused;
    },

    /** Ask a person, when the call's price says one must agree. A no ends the call here. */
    approve: async (
      call: Call,
      route: TrustedMcpRoute,
      audited: Audited | undefined,
    ): AsyncResult<undefined, Response> => {
      const refused = await approval(route, audited, context);

      if (refused === undefined) {
        return ok(undefined);
      }

      await call.finish?.(refused, { refused: true });

      return err(jsonRpcError(403, { code: -32_003, message: refused }, call.id));
    },

    /** Swap the caller's credential for the upstream one and forward. */
    forward: async (call: Call, credential: UpstreamCredential): AsyncResult<Response, Response> =>
      ok(
        await forwardToUpstream(call.request, options.upstream, {
          deadline: call.deadline,
          bearer: credential.bearer,
        }),
      ),

    /** Hide from a listing what the caller could not have called anyway, and screen what reaches the model. */
    rewrite: (response: Response, answered: Answered<P>): AsyncResult<Response, Response> =>
      rewriteAnswer(response, answered, context),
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
  { principal, credential }: { principal: Principal<P>; credential: UpstreamCredential },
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
  const changed = await context.record.refuse(labels, credential);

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
    const [off] = coveringResources(context.closed, target.name);

    if (off !== undefined) {
      return `the resource '${off.label}', which also covers this URI and is turned off`;
    }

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

/** Why a tool call's arguments do not match its recorded definition, or `undefined` when they do. */
function wrongArguments<P extends string>(tool: Target, context: ProxyContext<P>): string | undefined {
  const definition = context.definitions.get(tool.name) ?? context.definitions.get(`tool:${tool.name}`);

  if (definition === undefined) {
    return undefined;
  }

  return checkArguments(tool.name, definition, argumentsOf(tool));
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
