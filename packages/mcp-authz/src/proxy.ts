import { getOAuthProtectedResourceMetadataUrl, oauthMetadataResponse } from '@modelcontextprotocol/server';
import type { AuthInfo } from '@modelcontextprotocol/server';
import { err, isUnexpectedError, ok, run } from 'awaitly';
import type { AsyncResult } from 'awaitly';
import { memoryTaskStore, listenedTasks, owns } from './proxy-tasks';
import { retriedState, stateSeal, unsealedRequest } from './proxy-state';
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
import type { Principal, Requirement } from './policy';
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
  requiredBy,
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
import { auditedCall, invocationOf, recordAttempt, recordedOnCompletion } from './proxy-audit';
import { approval } from './proxy-approval';
import { rewriteAnswer } from './proxy-rewrite';
import type { Answered } from './proxy-rewrite';

export { authenticatorFor } from './proxy-context';
export type { McpProxyOptions } from './proxy-context';
export { memoryTaskStore } from './proxy-tasks';
export type { TaskOwner, TaskStore } from './proxy-tasks';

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
      const invocation = await s.price(principal, route, credential);
      await s.resume(call, route, principal);
      const audited = await s.audit(call, invocation, principal);
      await s.approve(call, invocation, audited);
      const upstreamResponse = await s.forward(call, credential);

      const answer = await s.rewrite(upstreamResponse, {
        route,
        principal,
        credential,
      });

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

  const { permissions, approvals, requirements, closed, resources } = pricesOf(served);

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
    requirements,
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
    tasks: options.tasks ?? memoryTaskStore(),
    seal: stateSeal(options.requestStateKey, `${options.resourceServerUrl.href} ${options.server}`),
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
  const requirements = new Map<string, ReadonlyArray<Requirement<P>>>();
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

    if (price.requires !== undefined) {
      requirements.set(label, price.requires);
    }

    if (entry !== undefined) {
      resources.push({ ...entry, permission: price.permission });
    } else if (isResource(capability)) {
      unlocated.push(label);
    }
  }

  return { permissions, approvals, requirements, closed, resources: resourceIndex(resources, unlocated) };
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

    /** Refuse any method not on the list, and anything unpriced, unpermitted or changed; else what it invokes. */
    price: async (
      principal: Principal<P>,
      route: TrustedMcpRoute,
      credential: UpstreamCredential,
    ): AsyncResult<TrustedMcpRoute, Response> => {
      const priced = await authorizeMessage(context, { principal, credential }, route);

      return priced instanceof Response ? err(priced) : ok(priced.invocation);
    },

    /** Open the sealed `requestState` a retry carries, and send the upstream its own. */
    resume: async (
      call: Call,
      route: TrustedMcpRoute,
      principal: Principal<P>,
    ): AsyncResult<undefined, Response> => {
      const sealed = retriedState(route);

      if (sealed === undefined) {
        return ok(undefined);
      }

      const opened = await context.seal.open(sealed, { principal, route });

      if (!opened.ok) {
        return err(
          jsonRpcError(400, { code: -32_602, message: `Invalid params: ${opened.why}.` }, idOf(route)),
        );
      }

      call.request = unsealedRequest(call.request, route, opened.resumed);

      return ok(undefined);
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

      const { refusal, message } = refused;
      await call.finish?.(message, { refused: true });

      return err(jsonRpcError(403, { code: -32_003, message, data: { reason: refusal } }, call.id));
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
          scopesForCapability(readOf(entry.label), capabilityScopes, baseline),
        )
      : scopesForCapability(target, capabilityScopes, baseline),
  );

  return scopes.length > 0 ? [...new Set(scopes)] : undefined;
}

/** What reading under a label is, for its scopes: a skill's files are its skill's, a resource's its own. */
function readOf(label: string): { method: string; name: string } {
  return label.startsWith('skill:')
    ? { method: 'skills/get', name: label.slice('skill:'.length) }
    : { method: 'resources/read', name: label.slice('resource:'.length) };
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
  'skills/list',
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
  who: { principal: Principal<P>; credential: UpstreamCredential },
  route: TrustedMcpRoute,
): Promise<Response | Priced> {
  if (PASS_THROUGH.has(route.method)) {
    return { invocation: route };
  }

  const refusal = await refusalOf(context, who, route);

  if ('invocation' in refusal) {
    return refusal;
  }

  if ('response' in refusal) {
    return refusal.response;
  }

  const { onDecision, emitter } = context.options;

  await emitDecision(onDecision, who.principal, {
    decision: 'deny',
    reason: 'policy_denied',
    emitter: present(emitter) ? emitter : undefined,
  });

  return policyDenied(AccessDeniedError.notPermitted(principalLabel(who.principal), refusal.because));
}

/** A policy refusal, and why; or an answer that is not one, such as a malformed request. */
type Refusal = { because: string } | { response: Response };

/** A message that may go on, and the call it makes or, for `tasks/update`, continues: that is what is audited and approved. */
type Priced = { invocation: TrustedMcpRoute };

async function refusalOf<P extends string>(
  context: ProxyContext<P>,
  { principal, credential }: { principal: Principal<P>; credential: UpstreamCredential },
  route: TrustedMcpRoute,
): Promise<Refusal | Priced> {
  const can = granting(principal, context.permissions);
  const tasks = await taskRefusal(context, { principal, can }, route);

  if (!('startedBy' in tasks)) {
    return tasks;
  }

  if (TASK_METHODS.has(route.method)) {
    return { invocation: invocationOf(route, tasks.startedBy) };
  }

  const reached = reach(route);

  if (reached === undefined) {
    return {
      response: jsonRpcError(
        400,
        { code: -32_601, message: `Method not found: this proxy does not forward ${route.method}.` },
        idOf(route),
      ),
    };
  }

  if (!Array.isArray(reached)) {
    return { because: reached };
  }

  const labels: Array<string> = [];

  for (const target of reached) {
    const priced = priceTarget(target, context, can);

    if (!Array.isArray(priced)) {
      return { because: priced };
    }

    labels.push(...priced);
  }

  const lacked = argumentPermission(route, labels, { principal, context });

  if (lacked !== undefined) {
    return { because: `the permission '${lacked}'` };
  }

  // Priced and permitted, but the definition behind each name has to be the one
  // approved, checked now if it was not checked recently.
  const changed = await context.record.refuse(labels, credential);

  if (present(changed)) {
    return { because: changed };
  }

  return argumentRefusal(route, reached, context) ?? { invocation: route };
}

/**
 * A permission this call's own arguments ask for and the caller lacks. Arguments
 * a condition cannot read ask for it too: what cannot be judged is not let through.
 * A completion runs the prompt's handler without being a call of it, so it has
 * no arguments to judge and is held to every requirement.
 */
function argumentPermission<P extends string>(
  route: TrustedMcpRoute,
  labels: ReadonlyArray<string>,
  { principal, context }: { principal: Principal<P>; context: ProxyContext<P> },
): P | undefined {
  const call = route.method === 'completion/complete' ? undefined : route;

  return labels
    .flatMap((label) => requiredBy(context, label, call))
    .find((permission) => !principal.can(permission));
}

/** The arguments a tool takes are part of what was approved. */
function argumentRefusal<P extends string>(
  route: TrustedMcpRoute,
  [tool]: ReadonlyArray<Target>,
  context: ProxyContext<P>,
): Refusal | undefined {
  const wrong =
    route.method === 'tools/call' && tool !== undefined ? wrongArguments(tool, context) : undefined;

  return present(wrong)
    ? { response: jsonRpcError(400, { code: -32_602, message: `Invalid params: ${wrong}` }, idOf(route)) }
    : undefined;
}

/**
 * Why a message may not reach the tasks it names, or the tool that started each
 * when this caller started them all through a tool they may still call. Someone
 * else's task reads as no task at all: its id says nothing about whether it exists.
 */
async function taskRefusal<P extends string>(
  context: ProxyContext<P>,
  { principal, can }: { principal: Principal<P>; can: (permission: string) => boolean },
  route: TrustedMcpRoute,
): Promise<Refusal | { startedBy: Array<string> }> {
  const tasks = tasksReached(route);

  if (tasks === undefined) {
    return { because: `a ${route.method} that names no task, or names one other than by its id` };
  }

  const startedBy: Array<string> = [];

  for (const taskId of tasks) {
    const owner = await context.tasks.get(taskId);

    if (!owns(owner, principal, context.options.server)) {
      return { response: noSuchTask(taskId, route) };
    }

    const permission = context.permissions.get(owner.tool);

    if (permission === undefined || !can(permission)) {
      return { because: `the permission for '${owner.tool}', which started task '${taskId}'` };
    }

    // What the starting call's arguments needed is needed for as long as the task is reached.
    const gone = owner.requires?.find((needed) => !holds(principal, needed));

    if (gone !== undefined) {
      return { because: `the permission '${gone}', which task '${taskId}' was started with` };
    }

    startedBy.push(owner.tool);
  }

  return { startedBy };
}

/** Whether a principal holds a permission named by a stored record, which no type vouches for. */
function holds(principal: Pick<Principal, 'permissions'>, permission: string): boolean {
  return principal.permissions.includes('*') || principal.permissions.includes(permission);
}

/** The same answer for someone else's task as for one that never existed. */
function noSuchTask(taskId: string, route: TrustedMcpRoute): Response {
  return jsonRpcError(400, { code: -32_602, message: `Invalid params: no task '${taskId}'.` }, idOf(route));
}

/** The record labels a target reaches when the principal may reach it, or why it may not. */
function priceTarget<P extends string>(
  target: Target,
  context: ProxyContext<P>,
  can: (permission: string) => boolean,
): Array<string> | string {
  if (target.method === 'resources/read') {
    // Every registration covering the URI has to be satisfied, since which
    // one the upstream serves it from is its business. Inside a skill's folder
    // the skill alone decides: the resources a skills server also lists there
    // are the same files.
    const all = coveringResources(context.resources, target.name);
    const closed = coveringResources(context.closed, target.name);
    const bySkill = [...all, ...closed].some((entry) => isSkill(entry.label));
    const covering = bySkill ? all.filter((entry) => isSkill(entry.label)) : all;
    const [off] = bySkill ? closed.filter((entry) => isSkill(entry.label)) : closed;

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

function isSkill(label: string): boolean {
  return label.startsWith('skill:');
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

/** The requests about a task a tool call started. Each names it in `taskId` and `Mcp-Name`. */
const TASK_METHODS = new Set(['tasks/get', 'tasks/update', 'tasks/cancel']);

/** The tasks a message reaches, or `undefined` when it names them wrongly. */
function tasksReached(route: TrustedMcpRoute): Array<string> | undefined {
  if (TASK_METHODS.has(route.method)) {
    return route.name === undefined || route.name === '' ? undefined : [route.name];
  }

  return route.method === 'subscriptions/listen' ? listenedTasks(route.body) : [];
}

/** A skill, or a folder of one, is reached by its URI, and read as the files under it are. */
const READ_BY_URI = new Set(['skills/get', 'resources/directory/read']);

const URI_PARAMS = z.object({ params: z.object({ uri: z.string().min(1) }) });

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

  if (READ_BY_URI.has(route.method)) {
    const uri = URI_PARAMS.safeParse(route.body).data?.params.uri;

    return uri === undefined
      ? `a ${route.method} that names no URI`
      : [{ ...route, method: 'resources/read', name: uri }];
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
