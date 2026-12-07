/**
 * OpenTelemetry for mcp-contract's security events. Depends on `@opentelemetry/api`
 * only, so it runs on Node and Workers. You initialise the SDK yourself.
 */
import { context, metrics, trace } from '@opentelemetry/api';
import type { Attributes, Counter, Span } from '@opentelemetry/api';
import type { Severity } from './drift';
import type { McpContractSecurityEvent, SecurityEventSink } from './security-event';

/** Autotel tail-sampling attributes that keep a security span through sampling. */
const TAIL_KEEP = 'autotel.sampling.tail.keep';
const TAIL_EVALUATED = 'autotel.sampling.tail.evaluated';

export type SecuritySinkOptions = {
  /** Keep the span through autotel tail sampling. Default true. */
  forceKeep?: boolean;
};

/** Whether a string is there to record: an empty one counts as absent. */
function present(value: string | undefined): value is string {
  return value !== undefined && value !== '';
}

// autotel-audit's securityEvent() names: a dashboard or alert built on them
// picks these events up with no mcp-contract-specific query.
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
function securityAttrs(event: McpContractSecurityEvent): Attributes {
  const { name, outcome } = SECURITY_NAMES[event.event];

  const attrs: Attributes = {
    'autotel.security': true,
    'security.event': name,
    'security.category': 'llm',
    'security.outcome': outcome,
    'security.severity': 'severity' in event ? SECURITY_SEVERITY[event.severity] : 'warning',
    'security.reason': event.event,
    'mcp_contract.event': event.type,
  };

  if ('name' in event) {
    attrs['security.target_type'] = event.kind;
    attrs['security.target_id'] = event.name;
  }

  if ('liveHash' in event) {
    attrs['security.definition_hash'] = event.liveHash;
    attrs['mcp_contract.drift.severity'] = event.severity;
  }

  if ('recordedHash' in event && present(event.recordedHash)) {
    attrs['security.recorded_definition_hash'] = event.recordedHash;
  }

  if (present(event.emitter)) {
    attrs['mcp_contract.emitter'] = event.emitter;
  }

  return attrs;
}

/** A short span for a finding that has no recording span to join, linked to the one it came from. */
function securitySpan(origin: Span | undefined): Span {
  if (origin === undefined) {
    return trace.getTracer('mcp-contract').startSpan('mcp_contract.security');
  }

  // A child of the ended span, so the finding stays in the request's trace.
  return trace
    .getTracer('mcp-contract')
    .startSpan(
      'mcp_contract.security',
      { links: [{ context: origin.spanContext() }] },
      trace.setSpan(context.active(), origin),
    );
}

/**
 * Records `mcp_contract.security.v1` with autotel-audit's `security.*` names as an
 * event on the active span while it records, or as the attributes of a short
 * span of its own when there is none or it has ended, and counts it on
 * `autotel.security.events` by event, category, outcome and severity.
 */
export function createOtelSecuritySink(options?: SecuritySinkOptions): SecurityEventSink {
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
    counter ??= metrics.getMeter('mcp-contract').createCounter('autotel.security.events', {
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
