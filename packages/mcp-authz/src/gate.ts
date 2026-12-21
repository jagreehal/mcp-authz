import type {
  CallToolResult,
  GetPromptResult,
  JSONObject,
  McpServer,
  ReadResourceResult,
  RegisteredPrompt,
  RegisteredResource,
  RegisteredResourceTemplate,
  RegisteredTool,
  ResourceMetadata,
  ResourceTemplate,
  ServerContext,
  Variables,
} from '@modelcontextprotocol/server';
import type { Principal } from './policy';
import { APPROVAL_TIMEOUT_MS, approvalPredicate, guarding } from './tools';
import type { ApprovalSink, AuditErrorSink, AuditSink, Capability } from './tools';

/**
 * Gate a server somebody else builds.
 *
 * `authz(policy)` is for tools you write. This is for the ones you already
 * have: an MCP server from another package, or one you are not ready to change,
 * whose tools were never declared with a permission.
 *
 * It cannot read a built server's tool list — the SDK keeps that private, and
 * no library can filter what it never saw. So this wraps the server *before*
 * registration and gates each call as it happens, which needs one hook from
 * whoever builds it:
 *
 * ```ts
 * // in their builder
 * const server = options.wrap ? options.wrap(new McpServer(info, opts)) : new McpServer(info, opts);
 *
 * // in your connector
 * buildServer(config, { wrap: (server) => gate(server, principal, { permissions: PERMISSIONS }) })
 * ```
 *
 * Unpermitted registrations are registered and immediately disabled rather than
 * skipped, so the caller still gets the handle its own code expects, and the
 * SDK does the list-filtering and the refusal.
 */

export type GateOptions<P extends string = string> = {
  /** The permission each capability costs. A registration it does not name fails the boot. */
  permissions: PermissionMap<P>;
  /** Same event as `authz`, for tools this package did not define. */
  onAudit?: AuditSink;
  /** Names this deployment on every event it emits. See `ServerOptions`. */
  emitter?: string;
  /** Receives a failed terminal audit write without changing the completed action's result. */
  onAuditError?: AuditErrorSink;
  /**
   * Name the thing a call touched, keyed by the same label as `permissions`.
   * Their tool, your domain knowledge.
   */
  audit?: Readonly<Record<string, ArgsReader<string | undefined>>>;
  /**
   * Ask a person before one of their tools runs, keyed by the same label. The
   * one thing worth adding to somebody else's destructive tool without touching
   * their code.
   */
  approval?: Readonly<Record<string, boolean | ArgsReader<boolean>>>;
  /** Awaited human decision. Required when `approval` names anything. */
  onApproval?: ApprovalSink;
  /** Silence is a refusal after this long. Defaults to 45s, as in `authz`. */
  approvalTimeoutMs?: number;
};

/** Bare name for a tool, `prompt:`/`resource:` prefixed for the rest. */
export type PermissionMap<P extends string> = Readonly<Record<string, P>> | ReadonlyMap<string, P>;

/** What the SDK hands a callback first: parsed arguments, a URI, or the request context. */
type CallbackArg = JSONObject | URL | ServerContext | Variables;

/**
 * Reads a capability's arguments. Method syntax, so a reader typed for its own
 * tool's arguments is still assignable here.
 */
type ArgsReader<R> = { read(args: CallbackArg): R }['read'];

type Registered = RegisteredTool | RegisteredPrompt | RegisteredResource | RegisteredResourceTemplate;

type CallbackResult = CallToolResult | GetPromptResult | ReadResourceResult;

type Callback<R extends CallbackResult> = (
  this: Registered,
  first: CallbackArg,
  ...rest: Array<CallbackArg>
) => R | Promise<R>;

type RegistrationConfig = { title?: string; description?: string };

/** What a register method returns. `gate` only needs to switch it off. */
type Handle = { disable?: () => void } | undefined;

/**
 * The three register methods, as `gate` calls them. Optional because a server
 * somebody else built need not have all three; calling a missing one throws.
 */
type Registrar = {
  registerTool?(name: string, config: RegistrationConfig, callback: Callback<CallToolResult>): Handle;
  registerPrompt?(name: string, config: RegistrationConfig, callback: Callback<GetPromptResult>): Handle;
  registerResource?(
    name: string,
    uri: string | ResourceTemplate,
    config: ResourceMetadata,
    callback: Callback<ReadResourceResult>,
  ): Handle;
};

type Gating<P extends string> = {
  principal: Principal<P>;
  required: ReadonlyMap<string, P>;
  options: Omit<GateOptions<P>, 'permissions'>;
};

/** A registration `gate` has priced, and whether it asks a person first. */
type Admitted<P extends string> = {
  kind: Capability;
  name: string;
  label: string;
  permission: P;
  needsApproval: ArgsReader<boolean> | undefined;
};

export function gate<P extends string>(
  server: McpServer,
  principal: Principal<P>,
  { permissions, ...options }: GateOptions<P>,
): McpServer {
  // A plain record has no Symbol.iterator; every ReadonlyMap does.
  const required: ReadonlyMap<string, P> =
    Symbol.iterator in permissions ? new Map(permissions) : new Map(Object.entries(permissions));

  const gating: Gating<P> = { principal, required, options };
  const registrar: Registrar = server;
  const registerTool = registrar.registerTool?.bind(server);
  const registerPrompt = registrar.registerPrompt?.bind(server);
  const registerResource = registrar.registerResource?.bind(server);

  const gated = <R extends CallbackResult>(
    admitted: Admitted<P>,
    callback: Callback<R>,
    register: (guarded: Callback<R>) => Handle,
  ): Handle => settle(principal, admitted, register(guard(gating, admitted, callback)));

  const methods: Registrar = {
    registerTool: (name, config, callback) =>
      gated(admit(gating, 'tool', name), callback, (guarded) => present(registerTool)(name, config, guarded)),
    registerPrompt: (name, config, callback) =>
      gated(admit(gating, 'prompt', name), callback, (guarded) =>
        present(registerPrompt)(name, config, guarded),
      ),
    // The SDK's own four parameters, taken whole.
    registerResource: (name, ...[uri, config, callback]) =>
      gated(admit(gating, 'resource', name), callback, (guarded) =>
        present(registerResource)(name, uri, config, guarded),
      ),
  };

  // Own properties shadow the prototype's methods, so every other method still
  // runs on the server itself, private fields and all.
  for (const [method, value] of Object.entries(methods)) {
    Object.defineProperty(server, method, { value, writable: true, configurable: true });
  }

  return server;
}

function present<F>(register: F | undefined): F {
  if (register === undefined) {
    throw new TypeError('gate(): the server has no such register method.');
  }

  return register;
}

function admit<P extends string>(
  { required, options }: Gating<P>,
  kind: Capability,
  name: string,
): Admitted<P> {
  const label = kind === 'tool' ? name : `${kind}:${name}`;
  const permission = required.get(label);

  if (permission === undefined) {
    // Deny by default, loudly. Dropping it silently is how a tool nobody
    // priced ends up reachable by everyone, or by nobody, with no error.
    throw new Error(
      `gate(): no permission declared for ${kind} '${name}'. ` +
        `Add '${label}' to the permission map, or stop registering it.`,
    );
  }

  const needsApproval = approvalPredicate(options.approval?.[label]);

  if (needsApproval !== undefined && options.onApproval === undefined) {
    throw new Error(`gate(): ${kind} '${name}' asks for approval, but no 'onApproval' was passed.`);
  }

  return { kind, name, label, permission, needsApproval };
}

/** The callback, wrapped to audit and ask when the options call for either. */
function guard<P extends string, R extends CallbackResult>(
  { principal, options }: Gating<P>,
  admitted: Admitted<P>,
  callback: Callback<R>,
): Callback<R> {
  if (options.onAudit === undefined && admitted.needsApproval === undefined) {
    return callback;
  }

  const { kind, name, label, permission, needsApproval } = admitted;

  // The same wrapper `authz` capabilities use, so a gated tool and a
  // defined one cannot emit subtly different events or ask differently.
  const record = guarding<CallbackArg>({ kind, name, permission, audit: options.audit?.[label] }, principal, {
    onAudit: options.onAudit,
    onAuditError: options.onAuditError,
    onApproval: options.onApproval,
    approvalTimeoutMs: options.approvalTimeoutMs ?? APPROVAL_TIMEOUT_MS,
    needsApproval,
    emitter: options.emitter === '' ? undefined : options.emitter,
  });

  return async function guarded(this: Registered, first: CallbackArg, ...rest: Array<CallbackArg>) {
    return record(first, () => callback.call(this, first, ...rest), rest);
  };
}

function settle<P extends string>(
  principal: Principal<P>,
  admitted: Admitted<P>,
  registered: Handle,
): Handle {
  if (!principal.can(admitted.permission)) {
    if (registered?.disable === undefined) {
      throw new TypeError(
        `gate(): SDK registration for ${admitted.kind} '${admitted.name}' cannot be disabled safely.`,
      );
    }

    registered.disable();
  }

  return registered;
}
