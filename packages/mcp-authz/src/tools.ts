import { McpServer, UriTemplate } from '@modelcontextprotocol/server';
import type {
  CallToolResult,
  GetPromptResult,
  Icon,
  Implementation,
  JSONObject,
  ReadResourceResult,
  ResourceMetadata,
  ResourceTemplate,
  ServerCapabilities,
  ServerContext,
  StandardSchemaV1,
  StandardSchemaWithJSON,
  ToolAnnotations,
  ServerOptions as McpServerOptions,
  Variables,
} from '@modelcontextprotocol/server';
import { PARSED_JSON } from 'mcp-contract';
import type { ParsedJson } from 'mcp-contract';
import { z } from 'zod';
import { agentOf } from './policy';
import type { PermissionCatalog, Policy, Principal } from './policy';

/**
 * Tools, prompts and resources that carry the permission they require.
 *
 * Declaring it here rather than in a separate rules file is the whole point: it
 * is checked against the policy by the compiler, reconciled against the policy
 * at boot, and it cannot drift when somebody renames the tool.
 *
 * MCP exposes three things a caller can reach, so gating only tools leaves two
 * doors open. All three register the same way: check the permission, skip the
 * registration when the caller lacks it, audit what they do reach.
 */

/** Which of the three a caller reached. */
export type Capability = 'tool' | 'prompt' | 'resource';

/**
 * What an audit record can be about.
 *
 * Wider than `Capability` because `mcp-authz/openapi` gates HTTP operations
 * through the same events, and an auditor reading one store wants one shape.
 * The definition types stay narrow: an MCP tool cannot declare itself an
 * `operation`, because there is no such thing to declare.
 */
export type AuditedKind = Capability | 'operation';

/**
 * What happened, and who it was.
 *
 * `issuer` and `sub` are required because every path that reaches here is
 * downstream of a verified bearer token — they come from a `Principal`, which
 * cannot exist without one. That is what makes this an audit trail rather than
 * a log of claims somebody sent.
 *
 * If a mode ever forwards traffic without verifying identity, **it must omit
 * identity from its events rather than fill these in from decoded token
 * claims.** Decoded claims are attacker-controlled, and putting them in a field
 * named `sub` presents low-integrity data in a high-trust schema: the failure
 * mode is that it reads exactly like evidence. Give that mode its own event
 * type, tagged with whether the identity was verified, rather than widening
 * this one.
 */
export type AuditEvent = {
  /**
   * What this record is, and which shape it is in.
   *
   * These events leave the process for somebody's log store and are kept for
   * years, next to `mcp_authz.decision.v1` records that share half their
   * fields. A query that tells them apart by guessing which fields are present
   * breaks the first time either one grows a field.
   *
   * A new optional field does not move the `v1`. Changing what an existing
   * field means does, because a stored query cannot tell that apart.
   */
  type: 'mcp_authz.audit.v1';
  /**
   * The two events of one call, under one id.
   *
   * `attempt` and its terminal event are separate rows in whatever store they
   * land in, and correlating them by identity and timestamp breaks under
   * exactly the concurrency that makes the question worth asking.
   */
  callId: string;
  issuer: string;
  sub: string;
  email?: string;
  /**
   * Verified Workspace domain, when the AS passes `hd` through.
   *
   * The nearest thing to an organisation this library can prove. Key one by
   * `(issuer, domain)`: an issuer alone is right when each customer brings its
   * own authorization server, and wrong when one server serves them all.
   */
  domain?: string;
  /** The verified client (agent) the caller came through, when the issuer vouches for one. */
  client?: string;
  /** Who acted for the subject, when the token says: its `act.sub` (RFC 8693). With `sub`, the person and the agent. */
  actor?: string;
  /** Which deployment emitted this, when you named it. */
  emitter?: string;
  kind: AuditedKind;
  /** The registered name, e.g. `update_case`. */
  name: string;
  permission: string;
  /** Whatever the definition's own `audit` said the call touched, e.g. `case:C1234`. */
  resource?: string;
  decision: 'allow' | 'deny';
  phase: 'attempt' | 'success' | 'failure' | 'refused';
  /** Who approved it, when the capability asked for a second person. */
  approvedBy?: string;
  /** The compiled policy bundle that decided, when the call went through one (the proxy). */
  bundle?: string;
  at: string;
  durationMs?: number;
  error?: string;
};

const AUDIT_EVENT_TYPE = 'mcp_authz.audit.v1' as const;

/** Its result is awaited and otherwise ignored, so a database insert or a stream write can be returned as is. */
export type AuditSink = ((event: AuditEvent) => void) | ((event: AuditEvent) => Promise<void>);

export type AuditDeliveryFailure = {
  error: unknown;
  event: AuditEvent;
};

export type AuditErrorSink =
  ((failure: AuditDeliveryFailure) => void) | ((failure: AuditDeliveryFailure) => Promise<void>);

/**
 * What a human is being asked to approve, before it happens.
 *
 * Everything here was proved rather than claimed: the identity came off a
 * verified token and the permission was already checked, so the question left
 * for a person is only whether this particular call should happen.
 */
export type ApprovalRequest<A = unknown> = {
  issuer: string;
  sub: string;
  email?: string;
  kind: Capability;
  name: string;
  permission: string;
  /** The arguments the call would run with, so the message can name them. */
  arguments: A;
  /**
   * The answers the client sends with this round, when the server asked for
   * more input. Absent on a first call. Each round is asked about on its own.
   */
  inputResponses?: ParsedJson;
  /** Whatever the definition's own `audit` said the call touches. */
  resource?: string;
  at: string;
};

/**
 * Approving anonymously is not a second pair of eyes, so `by` is required on
 * the approving branch and the compiler will not let you omit it.
 */
export type ApprovalDecision =
  { approved: true; by: string; reason?: string } | { approved: false; by?: string; reason?: string };

export type ApprovalSink = (request: ApprovalRequest) => ApprovalDecision | Promise<ApprovalDecision>;

/** Thrown into the handler's place when a person said no, or said nothing in time. */
export class ApprovalRefusedError extends Error {
  readonly capability: string;
  readonly refusal: ApprovalRefusal;
  readonly by?: string;

  constructor(capability: string, answer: Omit<RefusedAnswer, 'approved'>) {
    // The SDK passes a client the message and nothing else, so the code goes in it.
    super(`${capability} was not approved (${answer.refusal}): ${answer.reason}`);
    this.name = 'ApprovalRefusedError';
    this.capability = capability;
    this.refusal = answer.refusal;
    this.by = answer.by;
  }
}

type InferArgs<S> = S extends StandardSchemaV1<unknown, infer Output> ? Output : undefined;

/** Shared by all three: what it costs, and what the call touched. */
type Gated<P extends string, A> = {
  /** Required to reach it. Typed to the policy's permissions, so a typo is a build error. */
  permission: P;
  /**
   * Name the thing the call touched, for the audit event. The library cannot
   * know that `{ caseId: 'C1234' }` means a case; the application always does.
   */
  audit?: (args: A) => string | undefined;
  /**
   * Ask a person before this runs. `true` for every call, or a predicate when
   * only some arguments warrant it — a refund over a threshold, a delete that
   * names production.
   *
   * This is not the permission check repeated. The caller already holds the
   * permission; approval is for actions that want a second person anyway.
   */
  approval?: boolean | ((args: A) => boolean);
};

export type ToolConfig<P extends string, S> = Gated<P, InferArgs<S>> & {
  title?: string;
  description?: string;
  inputSchema?: S;
  outputSchema?: StandardSchemaWithJSON;
  annotations?: ToolAnnotations;
  icons?: Array<Icon>;
};

export type PromptConfig<P extends string, S> = Gated<P, InferArgs<S>> & {
  title?: string;
  description?: string;
  argsSchema?: S;
  icons?: Array<Icon>;
};

export type ResourceConfig<P extends string> = Gated<P, URL> &
  ResourceMetadata & {
    /** The URI clients read, or a template for a family of them. */
    uri: string | ResourceTemplate;
  };

/**
 * Erased once built, so a server registers every capability the same way
 * whatever it accepts.
 */
export type Definition<P extends string, C = Principal<P>> = {
  /**
   * Unique key for the boot-time check. Bare for a tool, prefixed otherwise, so
   * a prompt sharing a tool's name stays a separate entry rather than shadowing
   * it.
   */
  label: string;
  kind: Capability;
  /** Exact protocol name used to refuse an unpermitted direct invocation before scope step-up. */
  routeName?: string;
  routeMatches?: (name: string) => boolean;
  permission: P;
  /** Whether this definition can ask for a person, so boot can check a sink exists. */
  approval?: boolean;
  register: (target: RegisterTarget<P, C>) => void;
};

/** Where, and for whom, a definition registers itself on one request's server. */
export type RegisterTarget<P extends string, C = Principal<P>> = {
  server: McpServer;
  principal: Principal<P>;
  context: C;
  guards: Guards<unknown>;
};

/** What every registration needs to record and, sometimes, to ask. */
export type Guards<A> = {
  onAudit?: AuditSink;
  onAuditError?: AuditErrorSink;
  /** Names this deployment on every event it emits. */
  emitter?: string;
  onApproval?: ApprovalSink;
  approvalTimeoutMs: number;
  /** Present only when this capability declared one. */
  needsApproval?: (args: A) => boolean;
};

/** The capability one invocation reached, and how to name what it touched. */
export type GuardedCall<A> = {
  kind: Capability;
  name: string;
  permission: string;
  audit: ((args: A) => string | undefined) | undefined;
};

/** Who reached it. Only who they are: `can` is contravariant in the permission union, and this never asks it anything. */
type Caller = Pick<Principal, 'issuer' | 'sub' | 'email' | 'domain' | 'client' | 'actor'>;

/** The fields both events of one call share. */
type AuditedCall = Omit<
  AuditEvent,
  'type' | 'decision' | 'phase' | 'at' | 'durationMs' | 'error' | 'approvedBy'
>;

/** How one terminal event differs from the attempt it closes. */
type Outcome = Pick<AuditEvent, 'decision' | 'phase' | 'approvedBy' | 'error'>;

const now = () => new Date().toISOString();
const namedApprover = z.string().trim().min(1);
const SDK_CONTEXT = z.object({ mcpReq: z.object({ inputResponses: PARSED_JSON.optional() }) });

/** What the SDK passes a callback after its arguments, its context last. With no schema, the context comes alone. */
type CallbackRest = ReadonlyArray<JSONObject | URL | ServerContext | Variables>;

/**
 * Everything that wraps a permitted invocation, whatever kind it is, and
 * whether the capability was defined here or wrapped by `gate`.
 *
 * Recording and asking live together because they share one decision: what the
 * call touches. Splitting them would mean calling `audit(args)` twice and
 * hoping the two answers stayed the same.
 */
export function guarding<A>(
  call: GuardedCall<A>,
  principal: Caller,
  guards: Guards<A>,
): <T>(args: A, run: () => T | Promise<T>, rest: CallbackRest) => Promise<T> {
  const { kind, name, permission, audit } = call;
  const { onAudit, onAuditError, onApproval, approvalTimeoutMs, needsApproval, emitter } = guards;

  return async (args, run, rest) => {
    const asking = needsApproval?.(args) === true;

    if (onAudit === undefined && !asking) {
      return run();
    }

    const started = performance.now();

    const base = {
      issuer: principal.issuer,
      sub: principal.sub,
      email: principal.email,
      domain: principal.domain,
      ...agentOf(principal),
      kind,
      name,
      permission,
      resource: audit?.(args),
    };

    // One id for both events of this call, made here because this is the only
    // place that knows they are the same call.
    const audited = auditedCall(base, emitter);

    const finish = (outcome: Outcome) =>
      deliverTerminalAudit(onAudit, onAuditError, {
        ...audited,
        ...outcome,
        at: now(),
        durationMs: performance.now() - started,
      });

    await onAudit?.({ type: AUDIT_EVENT_TYPE, ...audited, decision: 'allow', phase: 'attempt', at: now() });

    const approvedBy = asking
      ? await approval({
          ask: () => {
            if (onApproval === undefined) {
              throw new Error('no onApproval sink is configured');
            }

            const context = SDK_CONTEXT.safeParse(rest.at(-1) ?? args).data;

            return onApproval({
              ...base,
              arguments: args,
              inputResponses: context?.mcpReq.inputResponses,
              at: now(),
            });
          },
          timeoutMs: approvalTimeoutMs,
          refuse: async (answer) => {
            await finish({
              decision: 'deny',
              phase: 'refused',
              approvedBy: answer.by,
              error: answer.reason,
            });
            throw new ApprovalRefusedError(name, answer);
          },
        })
      : undefined;

    try {
      const result = await run();
      await finish({ decision: 'allow', phase: 'success', approvedBy });

      return result;
    } catch (error) {
      await finish({
        decision: 'allow',
        phase: 'failure',
        approvedBy,
        error: error instanceof Error ? error.message : String(error),
      });
      throw error;
    }
  };
}

function auditedCall(
  base: Omit<AuditedCall, 'callId' | 'emitter'>,
  emitter: string | undefined,
): AuditedCall {
  const audited: AuditedCall = { ...base, callId: crypto.randomUUID() };

  if (emitter !== undefined && emitter !== '') {
    audited.emitter = emitter;
  }

  return audited;
}

/** Ask a person and return who approved; `refuse` records the refusal and throws. */
async function approval(request: {
  ask: () => ApprovalDecision | Promise<ApprovalDecision>;
  timeoutMs: number;
  refuse: (answer: RefusedAnswer) => Promise<never>;
}): Promise<string> {
  const answer = await askApproval(request.ask, request.timeoutMs);

  return answer.approved ? answer.by : request.refuse(answer);
}

/**
 * How long a person has to answer before silence is a no: under the 60s idle
 * timeout most proxies ship with, so the refusal reaches the client.
 */
export const APPROVAL_TIMEOUT_MS = 45_000;

/**
 * Why a call that needed a person did not run, for a client to act on: someone
 * said no, nobody answered in time, or the approver could not be asked or gave
 * no usable answer.
 */
export type ApprovalRefusal = 'approval_refused' | 'approval_timeout' | 'approval_unavailable';

/** What asking a person came to: who said yes, or why it is a no. */
export type ApprovalAnswer = { approved: true; by: string } | RefusedAnswer;

export type RefusedAnswer = { approved: false; refusal: ApprovalRefusal; reason: string; by?: string };

/**
 * Ask a person, but not forever, and read the answer strictly: a sink that
 * throws, a late answer, and a yes that names nobody are all a no. Shared by
 * embed mode and the proxy, so a person's yes means the same thing in both.
 *
 * The caller waits on an open request, so keep the deadline under the idle
 * timeout of whatever proxy sits in front.
 */
export async function askApproval(
  ask: () => ApprovalDecision | Promise<ApprovalDecision>,
  timeoutMs: number,
): Promise<ApprovalAnswer> {
  let timer: ReturnType<typeof setTimeout> | undefined;

  const expiry = new Promise<ApprovalAnswer>((resolve) => {
    timer = setTimeout(
      () =>
        resolve({ approved: false, refusal: 'approval_timeout', reason: `no answer within ${timeoutMs}ms` }),
      timeoutMs,
    );
  });

  try {
    return await Promise.race([Promise.resolve(ask()).then(answerOf), expiry]);
  } catch (error) {
    // A sink that throws refuses, rather than letting the action through on the
    // strength of a Slack outage.
    const reason = error instanceof Error ? error.message : String(error);

    return { approved: false, refusal: 'approval_unavailable', reason };
  } finally {
    clearTimeout(timer);
  }
}

function answerOf(decision: ApprovalDecision): ApprovalAnswer {
  if (!decision.approved) {
    return {
      approved: false,
      refusal: 'approval_refused',
      reason: decision.reason ?? 'refused',
      by: decision.by,
    };
  }

  // The type requires `by`, but a sink written in plain JS can still omit it.
  const by = namedApprover.safeParse(decision.by);

  return by.success
    ? { approved: true, by: by.data }
    : { approved: false, refusal: 'approval_unavailable', reason: 'approval did not name who gave it' };
}

async function deliverTerminalAudit(
  sink: AuditSink | undefined,
  onError: AuditErrorSink | undefined,
  // Stamped here rather than at each call site: `base` is spread into the
  // approval request too, which is a question rather than a record.
  event: Omit<AuditEvent, 'type'>,
): Promise<void> {
  try {
    await sink?.({ type: AUDIT_EVENT_TYPE, ...event });
  } catch (error) {
    try {
      await onError?.({ error, event: { type: AUDIT_EVENT_TYPE, ...event } });
    } catch {
      // The handler returned or threw. An observer cannot change that result.
    }
  }
}

function toolsFor<P extends string, C, H>(handlerContext: (context: C, principal: Principal<P>) => H) {
  return function tool<S extends StandardSchemaWithJSON | undefined = undefined>(
    name: string,
    config: ToolConfig<P, S>,
    handler: (args: InferArgs<S>, context: H) => CallToolResult | Promise<CallToolResult>,
  ): Definition<P, C> {
    const { permission, audit, approval, ...toolConfig } = config;

    return {
      label: name,
      kind: 'tool',
      routeName: name,
      permission,
      approval: Boolean(approval),
      register({ server, principal, context, guards }) {
        // Not registered rather than registered-and-refused: a tool you cannot
        // call should not appear in tools/list, and leaving it out is also the
        // only filtering code this needs.
        if (!principal.can(permission)) {
          return;
        }

        const record = guarding({ kind: 'tool', name, permission, audit }, principal, {
          ...guards,
          needsApproval: approvalPredicate(approval),
        });

        server.registerTool<StandardSchemaWithJSON, StandardSchemaWithJSON>(
          name,
          toolConfig,
          parsedBySdk(async (args: InferArgs<S>, ...rest: Array<ServerContext>) =>
            record(args, () => handler(args, handlerContext(context, principal)), rest),
          ),
        );
      },
    };
  };
}

/** What the SDK hands a callback once it has parsed the arguments against the erased schema. */
type SdkParsedArgs = StandardSchemaWithJSON.InferOutput<StandardSchemaWithJSON>;

/**
 * Hands a callback typed by its schema to the SDK, which types it through a
 * conditional on that schema that a generic `S` cannot satisfy before it is
 * instantiated. The SDK parses the arguments against the same schema before it
 * calls back, so what arrives is what `InferArgs<S>` describes.
 */
function parsedBySdk<S, R>(
  callback: (args: InferArgs<S>, ...rest: Array<ServerContext>) => R,
): (args: SdkParsedArgs, ...rest: Array<ServerContext>) => R;
function parsedBySdk<R>(
  callback: (args: never, ...rest: Array<ServerContext>) => R,
): (args: never, ...rest: Array<ServerContext>) => R {
  return callback;
}

/**
 * Approval is decided per call, not per registration, because it turns on the
 * arguments — which is why it is the one check here that cannot be a decision
 * about whether to register something.
 */
export function approvalPredicate<A>(
  approval: boolean | ((args: A) => boolean) | undefined,
): ((args: A) => boolean) | undefined {
  if (approval === undefined || approval === false) {
    return undefined;
  }

  return approval === true ? () => true : approval;
}

function promptsFor<P extends string, C, H>(handlerContext: (context: C, principal: Principal<P>) => H) {
  return function prompt<S extends StandardSchemaWithJSON | undefined = undefined>(
    name: string,
    config: PromptConfig<P, S>,
    handler: (args: InferArgs<S>, context: H) => GetPromptResult | Promise<GetPromptResult>,
  ): Definition<P, C> {
    const { permission, audit, approval, ...promptConfig } = config;

    return {
      label: `prompt:${name}`,
      kind: 'prompt',
      routeName: name,
      permission,
      approval: Boolean(approval),
      register({ server, principal, context, guards }) {
        if (!principal.can(permission)) {
          return;
        }

        const record = guarding({ kind: 'prompt', name, permission, audit }, principal, {
          ...guards,
          needsApproval: approvalPredicate(approval),
        });

        server.registerPrompt<StandardSchemaWithJSON>(
          name,
          promptConfig,
          parsedBySdk(async (args: InferArgs<S>, ...rest: Array<ServerContext>) =>
            record(args, () => handler(args, handlerContext(context, principal)), rest),
          ),
        );
      },
    };
  };
}

function resourcesFor<P extends string, C, H>(handlerContext: (context: C, principal: Principal<P>) => H) {
  return function resource(
    name: string,
    config: ResourceConfig<P>,
    handler: (uri: URL, context: H) => ReadResourceResult | Promise<ReadResourceResult>,
  ): Definition<P, C> {
    const { permission, audit, approval, uri, ...metadata } = config;
    const routeTemplate = isUriString(uri) ? new UriTemplate(uri) : uri.uriTemplate;

    return {
      label: `resource:${name}`,
      kind: 'resource',
      // The URI as registered — a template keeps its `{placeholders}`. This is
      // the key a scope map is written against, and the one a concrete request
      // URI has to be resolved back to before a scope can be looked up.
      routeName: isUriString(uri) ? uri : routeTemplate.toString(),
      routeMatches: (target) => routeTemplate.match(target) !== null,
      permission,
      approval: Boolean(approval),
      register({ server, principal, context, guards }) {
        if (!principal.can(permission)) {
          return;
        }

        const record = guarding({ kind: 'resource', name, permission, audit }, principal, {
          ...guards,
          needsApproval: approvalPredicate(approval),
        });

        const read = async (target: URL, ...rest: Array<Variables | ServerContext>) =>
          record(target, () => handler(target, handlerContext(context, principal)), rest);

        if (isUriString(uri)) {
          server.registerResource(name, uri, metadata, read);
        } else {
          server.registerResource(name, uri, metadata, read);
        }
      },
    };
  };
}

/** A resource is registered at one URI or under a template; the SDK takes each through its own overload. */
function isUriString(uri: string | ResourceTemplate): uri is string {
  return z.string().safeParse(uri).success;
}

export type ServerOptions = Implementation & {
  /** Called on every permitted invocation. The one record tying a person to an action. */
  onAudit?: AuditSink;
  /**
   * Names this deployment on every event it emits.
   *
   * Set the same value in every entry point of one deployment — a dashboard
   * reading several of them cannot otherwise tell which server a call reached.
   * Left unset, the field is absent rather than guessed.
   */
  emitter?: string;
  /** Receives a failed terminal audit write without changing the completed action's result. */
  onAuditError?: AuditErrorSink;
  /**
   * Ask a person. Awaited while the caller's request stays open, so this holds
   * a connection for as long as it takes to answer — required as soon as any
   * capability declares `approval`, and refused at boot when one does and this
   * is missing.
   */
  onApproval?: ApprovalSink;
  /**
   * How long to wait before treating silence as a refusal. Defaults to 45s,
   * which is under the 60s idle timeout most proxies ship with. Raise it only
   * as far as whatever sits in front of this server will actually hold.
   */
  approvalTimeoutMs?: number;
  /** Pass-through SDK options; declared gated capabilities are merged in. */
  mcp?: McpServerOptions;
};

/**
 * A per-request server factory over a fixed set of capabilities, plus the
 * label-to-permission map that `createMcpFetch` reconciles against the policy
 * at boot.
 */
type ServerFactory<C> = ((context: C) => McpServer) & {
  permissions: ReadonlyMap<string, string>;
  routePermissions: ReadonlyMap<string, string>;
  permissionForRoute: (kind: Capability, name: string) => string | undefined;
  /**
   * Every registration a concrete request name reaches, templates included, in
   * registration order. More than one when an exact resource and a template
   * cover the same URI.
   */
  routesFor: (kind: Capability, name: string) => Array<{ routeName: string; permission: string }>;
};

function buildServer<P extends string, C>(
  definitions: ReadonlyArray<Definition<P, C>>,
  options: ServerOptions,
  principalOf: (context: C) => Principal<P>,
): ServerFactory<C> {
  const permissions = new Map<string, string>();
  const routePermissions = new Map<string, string>();

  for (const definition of definitions) {
    if (permissions.has(definition.label)) {
      throw new Error(`'${definition.label}' is registered twice.`);
    }

    permissions.set(definition.label, definition.permission);

    if (definition.routeName !== undefined) {
      routePermissions.set(`${definition.kind}:${definition.routeName}`, definition.permission);
    }
  }

  // Asking nobody is not approving. A capability that wants a person and has no
  // way to reach one would otherwise refuse every call at run time, or worse,
  // depending on which way somebody defaulted it.
  const unaskable = definitions.flatMap((definition) =>
    definition.approval === true ? [definition.label] : [],
  );

  if (unaskable.length > 0 && options.onApproval === undefined) {
    throw new Error(
      `MCP approval is not configured\n\n` +
        `These capabilities ask for a person:\n${unaskable.map((label) => `  ${label}`).join('\n')}\n\n` +
        `Pass \`onApproval\` to server(), or drop \`approval\` from them.`,
    );
  }

  // Advertise what this server has, rather than all three every time. A client
  // seeing `prompts` and then an empty list has to ask to learn there is
  // nothing, and the answer never changes.
  const factory = (context: C): McpServer => {
    const principal = principalOf(context);
    const enabled = definitions.filter((definition) => principal.can(definition.permission));

    const declared: ServerCapabilities = {};

    if (enabled.some((definition) => definition.kind === 'tool')) {
      declared.tools = {};
    }

    if (enabled.some((definition) => definition.kind === 'prompt')) {
      declared.prompts = {};
    }

    if (enabled.some((definition) => definition.kind === 'resource')) {
      declared.resources = {};
    }

    const {
      onAudit,
      onAuditError,
      onApproval,
      emitter,
      approvalTimeoutMs = APPROVAL_TIMEOUT_MS,
      mcp: mcpOptions = {},
      ...serverInfo
    } = options;

    const server = new McpServer(serverInfo, {
      ...mcpOptions,
      capabilities: { ...mcpOptions.capabilities, ...declared },
    });

    const guards = { onAudit, onAuditError, onApproval, approvalTimeoutMs, emitter };

    for (const definition of enabled) {
      definition.register({ server, principal, context, guards });
    }

    return server;
  };

  // The SDK serves an exact resource ahead of any template, whatever order they
  // were registered in, so picking the first match here could price one
  // registration and run another. Returning all of them lets the gate demand
  // every permission and scope that could apply.
  const routesFor = (kind: Capability, name: string) =>
    definitions.flatMap((definition) =>
      definition.kind === kind &&
      definition.routeName !== undefined &&
      (definition.routeMatches?.(name) ?? definition.routeName === name)
        ? [{ routeName: definition.routeName, permission: definition.permission }]
        : [],
    );

  return Object.assign(factory, {
    permissions,
    routePermissions,
    routesFor,
    permissionForRoute: (kind: Capability, name: string) => routesFor(kind, name)[0]?.permission,
  });
}

/**
 * Everything bound to one policy: `permission` accepts only what that policy can
 * grant, in all four places, from one call.
 *
 * The policy is a type carrier here and is never invoked. Authorization happens
 * once per request when the principal is resolved, not once per definition.
 *
 * ```ts
 * const { tool, prompt, resource, server } = authz(policy);
 * ```
 */
function bindAuthz<P extends string, C, H>(
  _permissions: Policy<P> | PermissionCatalog<P>,
  principalOf: (context: C) => Principal<P>,
  handlerContext: (context: C, principal: Principal<P>) => H,
) {
  // Inferred rather than annotated: writing the return type out widens `P` back
  // to `string`, and a permission typo stops being a build error, which is the
  // one thing a library can do that a gateway cannot.
  return {
    tool: toolsFor<P, C, H>(handlerContext),
    prompt: promptsFor<P, C, H>(handlerContext),
    resource: resourcesFor<P, C, H>(handlerContext),
    server: (definitions: ReadonlyArray<Definition<P, C>>, options: ServerOptions) =>
      buildServer(definitions, options, principalOf),
  };
}

export function authz<P extends string>(
  policy: Policy<P> | PermissionCatalog<P>,
): ReturnType<typeof bindAuthz<P, Principal<P>, { principal: Principal<P> }>>;
export function authz<P extends string, C>(
  policy: Policy<P> | PermissionCatalog<P>,
  options: { principal: (context: C) => Principal<P> },
): ReturnType<typeof bindAuthz<P, C, C>>;
export function authz<P extends string, C>(
  policy: Policy<P> | PermissionCatalog<P>,
  options?: { principal: (context: C) => Principal<P> },
):
  | ReturnType<typeof bindAuthz<P, C, C>>
  | ReturnType<typeof bindAuthz<P, Principal<P>, { principal: Principal<P> }>> {
  if (options) {
    return bindAuthz(policy, options.principal, (context) => context);
  }

  return bindAuthz(
    policy,
    (principal: Principal<P>) => principal,
    (_context, principal) => ({ principal }),
  );
}
