import { err, ok } from 'awaitly';
import type { AsyncResult } from 'awaitly';
import { permissionForFlatMap } from './ladder';
import { agentOf } from './policy';
import type { Principal } from './policy';
import type { TrustedMcpRoute } from './routing';
import type { AuditErrorSink, AuditEvent, AuditSink } from './tools';
import { coveringResources } from './resource-uris';
import { jsonRpcError, now, present } from './proxy-context';
import type { Audited, Call, McpProxyOptions, ProxyContext } from './proxy-context';

/**
 * The `attempt` event, before the call runs; its terminal event is written
 * when it ends. An attempt the sink refuses is a call that does not run.
 */
export async function recordAttempt(
  call: Call,
  audited: Audited | undefined,
  { onAudit: sink, onAuditError }: Pick<McpProxyOptions, 'onAudit' | 'onAuditError'>,
): AsyncResult<undefined, Response> {
  if (sink === undefined || audited === undefined) {
    return ok(undefined);
  }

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

  call.finish = terminalAudit(audited, sink, onAuditError);

  return ok(undefined);
}

function terminalAudit(
  audited: Audited,
  sink: AuditSink,
  onError: AuditErrorSink | undefined,
): (failure?: string, how?: { refused: boolean }) => Promise<void> {
  const started = performance.now();
  let written = false;

  return async (failure, how) => {
    if (written) {
      return;
    }

    written = true;

    const refused = how?.refused === true;

    const event: AuditEvent = {
      type: 'mcp_authz.audit.v1',
      ...audited,
      decision: refused ? 'deny' : audited.decision,
      phase: phaseOf(refused, failure),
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
export function recordedOnCompletion(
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

/**
 * The invocation a message makes, or for `tasks/update` the one it continues:
 * answers for a running task are input to the tool that started it, so they are
 * audited and approved as a call of that tool.
 */
export function invocationOf(route: TrustedMcpRoute, startedBy: ReadonlyArray<string>): TrustedMcpRoute {
  const [tool] = startedBy;

  return route.method === 'tasks/update' && tool !== undefined
    ? { ...route, method: 'tools/call', name: tool }
    : route;
}

const AUDITED_KIND = { 'tools/call': 'tool', 'prompts/get': 'prompt', 'resources/read': 'resource' } as const;

/**
 * What the audit log records about an invocation, or `undefined` for a method
 * that invokes nothing. A resource read names the first registration covering
 * its URI, and carries the URI itself as `resource`.
 */
export function auditedCall<P extends string>(
  route: TrustedMcpRoute,
  principal: Principal<P>,
  context: ProxyContext<P>,
): Audited | undefined {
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

  const audited: Audited = {
    callId: crypto.randomUUID(),
    issuer: principal.issuer,
    sub: principal.sub,
    kind: AUDITED_KIND[route.method],
    name: first === undefined ? name : first.label.slice('resource:'.length),
    permission,
    decision: 'allow',
    bundle: context.bundle,
    ...agentOf(principal),
  };

  addPresent(audited, { email: principal.email, domain: principal.domain, emitter: context.options.emitter });

  if (reading) {
    audited.resource = name;
  }

  return audited;
}

export function isAuditedMethod(method: string): method is keyof typeof AUDITED_KIND {
  return Object.hasOwn(AUDITED_KIND, method);
}

function phaseOf(refused: boolean, failure: string | undefined): AuditEvent['phase'] {
  if (refused) {
    return 'refused';
  }

  return failure === undefined ? 'success' : 'failure';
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
