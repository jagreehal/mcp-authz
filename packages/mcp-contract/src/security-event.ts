/**
 * What `wrap` and mcp-authz's proxy hide, withhold or flag, as records a log store or
 * an OpenTelemetry backend can alert on. The warnings in the log say the same
 * to the person reading it; these are for the machine that pages them.
 *
 * No SDK and no `node:` imports, so the proxy can use it on any runtime.
 */
import { context } from '@opentelemetry/api';
import { canonical } from './definitions';
import type { Definition } from './definitions';
import { classify, worst } from './drift';
import type { Severity } from './drift';
import type { Screened } from './screen';
import { warn } from './warn';

export type Capability = 'tool' | 'prompt' | 'resource' | 'skill';

/** A capability left out because its live definition is not the one recorded. */
export type DefinitionChanged = {
  event: 'definition_changed';
  kind: Capability;
  name: string;
  /** SHA-256 of the recorded definition as canonical JSON, in hex. */
  recordedHash: string;
  /** SHA-256 of the live definition, computed the same way. */
  liveHash: string;
  /** The worst change, as `check` and mcp-authz's `record --check` grade it. */
  severity: Severity;
  reasons: Array<string>;
};

/** The server's instructions removed because they differ from the record. */
export type InstructionsChanged = {
  event: 'instructions_changed';
  /** Absent when no instructions were recorded. */
  recordedHash?: string;
  liveHash: string;
  severity: Severity;
  reasons: Array<string>;
};

/** A tool answer withheld for breaking its outputSchema, or flagged as addressed to the model. */
export type OutputScreened = {
  event: 'output_withheld' | 'output_flagged';
  kind: 'tool';
  name: string;
  reason: string;
};

export type SecurityFinding = DefinitionChanged | InstructionsChanged | OutputScreened;

export type McpContractSecurityEvent = {
  /** A new optional field keeps the `v1`. */
  type: 'mcp_contract.security.v1';
  at: string;
  /** Which deployment emitted this, when you named it. */
  emitter?: string;
} & SecurityFinding;

/** Synchronous, or asynchronous. Never awaited by the request it came from. */
export type SecurityEventSink =
  ((event: McpContractSecurityEvent) => void) | ((event: McpContractSecurityEvent) => Promise<void>);

export type SecurityReport = (finding: SecurityFinding | Promise<SecurityFinding>) => void;

/** SHA-256 of a definition's canonical JSON, so key order does not change it. */
export async function definitionHash(definition: Definition): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(JSON.stringify(canonical(definition))),
  );

  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function graded(recorded: Definition, live: Definition) {
  const reasons = classify(recorded, live);

  return { severity: worst(reasons), reasons: reasons.map((reason) => reason.message) };
}

/** `label` is the one `gate()` gives: a bare tool name, or `prompt:`, `resource:` or `skill:` before the name. */
export async function definitionChanged(
  label: string,
  { recorded, live }: { recorded: Definition; live: Definition },
): Promise<DefinitionChanged> {
  const kind = (['prompt', 'resource', 'skill', 'tool'] as const).find((prefix) =>
    label.startsWith(`${prefix}:`),
  );

  return {
    event: 'definition_changed',
    kind: kind ?? 'tool',
    name: kind === undefined ? label : label.slice(kind.length + 1),
    recordedHash: await definitionHash(recorded),
    liveHash: await definitionHash(live),
    ...graded(recorded, live),
  };
}

/** `live` is `{ instructions }` as the server sent them, the shape they are recorded in. */
export async function instructionsChanged(
  recorded: Definition | undefined,
  live: Definition,
): Promise<InstructionsChanged> {
  const found: InstructionsChanged = {
    event: 'instructions_changed',
    liveHash: await definitionHash(live),
    ...graded(recorded ?? {}, live),
  };

  if (recorded !== undefined) {
    found.recordedHash = await definitionHash(recorded);
  }

  return found;
}

export function outputScreened(
  tool: string,
  screened: Exclude<Screened, { verdict: 'pass' }>,
): OutputScreened {
  return {
    event: screened.verdict === 'withhold' ? 'output_withheld' : 'output_flagged',
    kind: 'tool',
    name: tool,
    reason: screened.warning,
  };
}

/**
 * Hands each finding to the sink without waiting for it: a security signal
 * must not slow or fail the request it came from, so a sink that throws is
 * logged and the request goes on.
 */
export function securityReporter(sink: SecurityEventSink | undefined, emitter?: string): SecurityReport {
  if (sink === undefined) {
    return () => {};
  }

  return (finding) => {
    // A finding resolves after hashing; the sink runs in the context it was reported from.
    const reportedIn = context.active();

    Promise.resolve(finding)
      .then(async (found) => {
        const event: McpContractSecurityEvent = {
          type: 'mcp_contract.security.v1',
          at: new Date().toISOString(),
          ...found,
        };

        if (emitter !== undefined && emitter !== '') {
          event.emitter = emitter;
        }

        await context.with(reportedIn, () => sink(event));
      })
      .catch((error: unknown) => {
        warn(
          `mcp-contract: onSecurityEvent failed: ${error instanceof Error ? error.message : String(error)}`,
        );
      });
  };
}
