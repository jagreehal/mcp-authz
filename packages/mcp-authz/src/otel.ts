/**
 * OpenTelemetry sinks for mcp-authz. Depends on `@opentelemetry/api` only, so it
 * runs on Node and Workers. You initialise the SDK yourself.
 */
import { context, metrics, propagation, trace } from '@opentelemetry/api';
import type { Attributes, Counter, Span } from '@opentelemetry/api';
import type { AuditEvent, AuditSink } from './tools.js';
import type { AuthorizationDecisionSink } from './decision.js';
import type { Severity } from './drift.js';
import type { McpAuthzSecurityEvent, SecurityEventSink } from './security-event.js';

/** Autotel tail-sampling attributes that keep authz spans through sampling. */
const TAIL_KEEP = 'autotel.sampling.tail.keep';
const TAIL_EVALUATED = 'autotel.sampling.tail.evaluated';

export type OtelSinkOptions = {
  /** Keep the active span through autotel tail sampling. Default true. */
  forceKeep?: boolean;
  /**
   * Secret for HMAC-SHA-256 digests of `sub`, `email` and `approvedBy`. Without
   * it the sinks leave those identifiers off the span.
   */
  hashKey?: string;
  /**
   * Copy the handler's error message (first 500 characters) onto the span.
   * Default false: `security.outcome` still marks the failure.
   */
  captureErrors?: boolean;
};

type Hasher = (value: string) => Promise<string>;

/** Whether a string is there to record: an empty one counts as absent. */
function present(value: string | undefined): value is string {
  return value !== undefined && value !== '';
}

function forceKeepSpan(span: Span): void {
  span.setAttribute(TAIL_EVALUATED, true);
  span.setAttribute(TAIL_KEEP, true);
  span.setAttribute('security.force_keep', true);
}

/**
 * Returns a keyed digest function: HMAC-SHA-256 over UTF-8, first 32 hex
 * characters. WebCrypto runs it on Node and Workers, and the Python package
 * produces the same digest for the same key.
 */
export function createIdentifierHasher(hashKey: string): Hasher {
  const encoder = new TextEncoder();

  const key = crypto.subtle.importKey(
    'raw',
    encoder.encode(hashKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );

  return async (value) => {
    const signature = await crypto.subtle.sign('HMAC', await key, encoder.encode(value));

    return Array.from(new Uint8Array(signature), (byte) => byte.toString(16).padStart(2, '0'))
      .join('')
      .slice(0, 32);
  };
}

/** The digest function the options ask for; none without a key, as with an empty one. */
function hasherFor(options: OtelSinkOptions | undefined): Hasher | undefined {
  const hashKey = options?.hashKey;

  return present(hashKey) ? createIdentifierHasher(hashKey) : undefined;
}

async function actorAttrs(
  event: { issuer: string; sub: string; email?: string; domain?: string; emitter?: string },
  hash: Hasher | undefined,
): Promise<Attributes> {
  const attrs: Attributes = { 'mcp_authz.issuer': event.issuer };

  if (hash !== undefined) {
    const sub = await hash(event.sub);
    attrs['mcp_authz.sub.hash'] = sub;
    attrs['enduser.id'] = sub;

    if (present(event.email)) {
      attrs['mcp_authz.email.hash'] = await hash(event.email);
    }
  }

  if (present(event.domain)) {
    attrs['mcp_authz.domain'] = event.domain;
  }

  if (present(event.emitter)) {
    attrs['mcp_authz.emitter'] = event.emitter;
  }

  return attrs;
}

/** The audit-specific attributes of an event. */
async function auditAttrs(
  event: AuditEvent,
  { hash, options }: { hash: Hasher | undefined; options: OtelSinkOptions | undefined },
): Promise<Attributes> {
  return {
    'mcp_authz.event': event.type,
    'mcp_authz.audit.call_id': event.callId,
    'mcp_authz.audit.kind': event.kind,
    'mcp_authz.audit.name': event.name,
    'mcp_authz.audit.permission': event.permission,
    'mcp_authz.audit.phase': event.phase,
    'mcp_authz.audit.decision': event.decision,
    'security.event': `mcp_authz.audit.${event.phase}`,
    'security.category': 'authorization',
    'security.outcome': auditFailed(event) ? 'failure' : 'success',
    ...(await optionalAuditAttrs(event, { hash, options })),
  };
}

/** The audit attributes an event carries only sometimes. */
async function optionalAuditAttrs(
  event: AuditEvent,
  { hash, options }: { hash: Hasher | undefined; options: OtelSinkOptions | undefined },
): Promise<Attributes> {
  const attrs: Attributes = {};

  if (present(event.resource)) {
    attrs['mcp_authz.audit.resource'] = event.resource;
  }

  if (present(event.approvedBy) && hash !== undefined) {
    attrs['mcp_authz.audit.approved_by.hash'] = await hash(event.approvedBy);
  }

  if (event.durationMs !== undefined) {
    attrs['mcp_authz.audit.duration_ms'] = event.durationMs;
  }

  if (present(event.error) && options?.captureErrors === true) {
    attrs['mcp_authz.audit.error'] = event.error.slice(0, 500);
  }

  return attrs;
}

function auditFailed(event: AuditEvent): boolean {
  return event.decision === 'deny' || event.phase === 'failure' || event.phase === 'refused';
}

/** Writes `mcp_authz.audit.v1` onto the active span, if there is one. */
export function createOtelAuditSink(options?: OtelSinkOptions): AuditSink {
  const hash = hasherFor(options);

  return async (event) => {
    const span = trace.getActiveSpan();

    if (!span) {
      return;
    }

    span.setAttributes({
      ...(await actorAttrs(event, hash)),
      ...(await auditAttrs(event, { hash, options })),
    });

    if (options?.forceKeep !== false) {
      forceKeepSpan(span);
    }
  };
}

/** Writes `mcp_authz.decision.v1` onto the active span, if there is one. */
export function createOtelDecisionSink(options?: OtelSinkOptions): AuthorizationDecisionSink {
  const hash = hasherFor(options);

  return async (event) => {
    const span = trace.getActiveSpan();

    if (!span) {
      return;
    }

    const attrs: Attributes = {
      ...(await actorAttrs(event, hash)),
      'mcp_authz.event': event.type,
      'mcp_authz.decision': event.decision,
      'mcp_authz.roles': event.roles.join(','),
      'mcp_authz.permissions': event.permissions.join(','),
      'security.event': 'mcp_authz.access.decision',
      'security.category': 'authorization',
      'security.outcome': event.decision === 'allow' ? 'success' : 'failure',
      'security.severity': event.decision === 'allow' ? 'info' : 'warning',
    };

    if (present(event.reason)) {
      attrs['mcp_authz.decision.reason'] = event.reason;
    }

    span.setAttributes(attrs);

    if (options?.forceKeep !== false) {
      forceKeepSpan(span);
    }
  };
}

// autotel-audit's securityEvent() names: a dashboard or alert built on them
// picks these events up with no mcp-authz-specific query.
const SECURITY_NAMES = {
  definition_changed: { name: 'llm.manifest.suspicious', outcome: 'blocked' },
  instructions_changed: { name: 'llm.manifest.suspicious', outcome: 'blocked' },
  output_withheld: { name: 'llm.output.blocked', outcome: 'blocked' },
  // Flagged, not stopped: the answer reached the model with a notice in front.
  output_flagged: { name: 'llm.prompt_injection.detected', outcome: 'success' },
} as const;

const SECURITY_SEVERITY: Record<Severity, string> = {
  dangerous: 'critical',
  breaking: 'warning',
  additive: 'info',
};

/** Hashes and names only: a definition or an answer can carry what the upstream was told. */
function securityAttrs(event: McpAuthzSecurityEvent): Attributes {
  const { name, outcome } = SECURITY_NAMES[event.event];

  const attrs: Attributes = {
    'autotel.security': true,
    'security.event': name,
    'security.category': 'llm',
    'security.outcome': outcome,
    'security.severity': 'severity' in event ? SECURITY_SEVERITY[event.severity] : 'warning',
    'security.reason': event.event,
    'mcp_authz.event': event.type,
  };

  if ('name' in event) {
    attrs['security.target_type'] = event.kind;
    attrs['security.target_id'] = event.name;
  }

  if ('liveHash' in event) {
    attrs['security.definition_hash'] = event.liveHash;
    attrs['mcp_authz.drift.severity'] = event.severity;
  }

  if ('recordedHash' in event && present(event.recordedHash)) {
    attrs['security.recorded_definition_hash'] = event.recordedHash;
  }

  if (present(event.emitter)) {
    attrs['mcp_authz.emitter'] = event.emitter;
  }

  return attrs;
}

/** A short span for a finding that has no recording span to join, linked to the one it came from. */
function securitySpan(origin: Span | undefined): Span {
  if (origin === undefined) {
    return trace.getTracer('mcp-authz').startSpan('mcp_authz.security');
  }

  // A child of the ended span, so the finding stays in the request's trace.
  return trace
    .getTracer('mcp-authz')
    .startSpan(
      'mcp_authz.security',
      { links: [{ context: origin.spanContext() }] },
      trace.setSpan(context.active(), origin),
    );
}

/**
 * Records `mcp_authz.security.v1` with autotel-audit's `security.*` names as an
 * event on the active span while it records, or as the attributes of a short
 * span of its own when there is none or it has ended, and counts it on
 * `autotel.security.events` by event, category, outcome and severity.
 */
export function createOtelSecuritySink(options?: OtelSinkOptions): SecurityEventSink {
  let counter: Counter | undefined;

  return (event) => {
    const attrs = securityAttrs(event);
    const active = trace.getActiveSpan();
    // Hashing finishes after the request, often after its span has ended, and an
    // ended span drops what is added to it.
    const joined = active?.isRecording() === true ? active : undefined;
    const span = joined ?? securitySpan(active);

    // An event per finding: one listing can hide several tools, and attributes on
    // the shared span would overwrite each other. The keep flags stay on the span,
    // where tail sampling reads them.
    if (joined === undefined) {
      span.setAttributes(attrs);
    } else {
      span.addEvent(SECURITY_NAMES[event.event].name, attrs);
      span.setAttribute('autotel.security', true);
    }

    if (options?.forceKeep !== false) {
      span.setAttributes({ [TAIL_EVALUATED]: true, [TAIL_KEEP]: true, 'autotel.security.force_keep': true });
    }

    if (joined === undefined) {
      span.end();
    }

    // Created on first use, so a meter provider registered after this sink still counts.
    counter ??= metrics.getMeter('mcp-authz').createCounter('autotel.security.events', {
      description: 'Security events by name, category, outcome, and severity',
    });
    counter.add(1, {
      event: attrs['security.event'],
      category: attrs['security.category'],
      outcome: attrs['security.outcome'],
      severity: attrs['security.severity'],
    });
  };
}

export type OtelAuthzSinks = {
  onAudit: AuditSink;
  onDecision: AuthorizationDecisionSink;
  onSecurityEvent: SecurityEventSink;
};

/** The sinks for `onAudit` (server), `onDecision` (fetch/proxy) and `onSecurityEvent` (proxy). */
export function createOtelAuthzSinks(options?: OtelSinkOptions): OtelAuthzSinks {
  const onAudit = createOtelAuditSink(options);
  const onDecision = createOtelDecisionSink(options);
  const onSecurityEvent = createOtelSecuritySink(options);

  return { onAudit, onDecision, onSecurityEvent };
}

/** A `fetch` that injects W3C trace context. Pass it as `upstream.fetch` to `createMcpProxy`. */
export function createTracedFetch(baseFetch: typeof fetch = fetch): typeof fetch {
  return (input: Request | string | URL, init?: RequestInit): Promise<Response> => {
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    propagation.inject(context.active(), headers, {
      set(carrier, key, value) {
        carrier.set(key, value);
      },
    });

    return baseFetch(input, { ...init, headers });
  };
}
