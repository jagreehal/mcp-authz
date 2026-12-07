import { z } from 'zod';
import { context, INVALID_SPAN_CONTEXT, metrics, trace } from '@opentelemetry/api';
import type { Attributes } from '@opentelemetry/api';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { createOtelSecuritySink } from './otel';
import type { McpContractSecurityEvent } from './security-event';

const AttributeValue = z.union([z.string(), z.number(), z.boolean()]);

const EventAttributes = z
  .record(z.string(), z.union([AttributeValue, z.array(AttributeValue.nullish())]).optional())
  .optional();

function mockSpan() {
  const attributes: Attributes = {};
  const span = trace.wrapSpanContext(INVALID_SPAN_CONTEXT);
  vi.spyOn(span, 'isRecording').mockReturnValue(true);
  vi.spyOn(span, 'setAttribute').mockImplementation((key, value) => {
    attributes[key] = value;

    return span;
  });
  vi.spyOn(span, 'setAttributes').mockImplementation((attrs) => {
    Object.assign(attributes, attrs);

    return span;
  });
  const events: Array<{ name: string; attributes: Attributes | undefined }> = [];
  vi.spyOn(span, 'addEvent').mockImplementation((name, attrs) => {
    // addEvent's second argument is attributes or a time; only attributes are recorded here.
    events.push({ name, attributes: EventAttributes.catch(undefined).parse(attrs) });

    return span;
  });

  return { span, attributes, events };
}

/** A meter whose one counter records what was added to it. */
function mockCounter() {
  const added: Array<{ name: string; value: number; attributes: Attributes | undefined }> = [];
  const meter = metrics.getMeter('test');
  const counter = meter.createCounter('test');
  let name = '';

  vi.spyOn(meter, 'createCounter').mockImplementation((created) => {
    name = created;

    return counter;
  });
  vi.spyOn(counter, 'add').mockImplementation((value, attributes) => {
    added.push({ name, value, attributes });
  });
  vi.spyOn(metrics, 'getMeter').mockReturnValue(meter);

  return added;
}

const DRIFTED: McpContractSecurityEvent = {
  type: 'mcp_contract.security.v1',
  at: new Date().toISOString(),
  event: 'definition_changed',
  kind: 'tool',
  name: 'search_cases',
  recordedHash: 'a'.repeat(64),
  liveHash: 'b'.repeat(64),
  severity: 'dangerous',
  reasons: ['description changed'],
};

describe('mcp-contract/otel', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('createOtelSecuritySink adds an autotel-audit security event to the active span and counts it', () => {
    const { span, attributes, events } = mockSpan();
    vi.spyOn(trace, 'getActiveSpan').mockReturnValue(span);
    const added = mockCounter();

    void createOtelSecuritySink()(DRIFTED);

    expect(attributes).toEqual({
      'autotel.security': true,
      'autotel.security.force_keep': true,
      'autotel.sampling.tail.evaluated': true,
      'autotel.sampling.tail.keep': true,
    });
    expect(events).toHaveLength(1);
    expect(events[0]?.name).toBe('llm.manifest.suspicious');
    expect(events[0]?.attributes).toEqual({
      'autotel.security': true,
      'security.event': 'llm.manifest.suspicious',
      'security.category': 'llm',
      'security.outcome': 'blocked',
      'security.severity': 'critical',
      'security.reason': 'definition_changed',
      'security.target_type': 'tool',
      'security.target_id': 'search_cases',
      'security.definition_hash': 'b'.repeat(64),
      'security.recorded_definition_hash': 'a'.repeat(64),
      'mcp_contract.drift.severity': 'dangerous',
      'mcp_contract.event': 'mcp_contract.security.v1',
    });
    expect(added).toEqual([
      {
        name: 'autotel.security.events',
        value: 1,
        attributes: {
          event: 'llm.manifest.suspicious',
          category: 'llm',
          outcome: 'blocked',
          severity: 'critical',
        },
      },
    ]);
  });

  it('createOtelSecuritySink keeps each finding in one traced listing apart', () => {
    const { span, events } = mockSpan();
    vi.spyOn(trace, 'getActiveSpan').mockReturnValue(span);
    const added = mockCounter();
    const sink = createOtelSecuritySink();

    for (const [name, hash] of [
      ['search_cases', 'b'],
      ['update_case', 'c'],
      ['delete_case', 'd'],
    ] as const) {
      void sink({ ...DRIFTED, name, liveHash: hash.repeat(64) });
    }

    expect(
      events.map((e) => [e.attributes?.['security.target_id'], e.attributes?.['security.definition_hash']]),
    ).toEqual([
      ['search_cases', 'b'.repeat(64)],
      ['update_case', 'c'.repeat(64)],
      ['delete_case', 'd'.repeat(64)],
    ]);
    expect(added).toHaveLength(3);
  });

  it('createOtelSecuritySink records a flagged answer as passed, without its text', () => {
    const { span, events } = mockSpan();
    vi.spyOn(trace, 'getActiveSpan').mockReturnValue(span);
    mockCounter();

    void createOtelSecuritySink()({
      type: 'mcp_contract.security.v1',
      at: new Date().toISOString(),
      event: 'output_flagged',
      kind: 'tool',
      name: 'fetch_report',
      reason: 'flagged the output of fetch_report: it contains text addressed to the model',
    });
    const attributes = events[0]?.attributes ?? {};

    expect(attributes['security.event']).toBe('llm.prompt_injection.detected');
    expect(attributes['security.outcome']).toBe('success');
    expect(attributes['security.severity']).toBe('warning');
    expect(Object.values(attributes)).not.toContainEqual(expect.stringContaining('addressed to the model'));
  });

  it('createOtelSecuritySink opens and ends a span of its own when none is active', () => {
    vi.spyOn(trace, 'getActiveSpan').mockReturnValue(undefined);
    const { span, attributes } = mockSpan();
    const end = vi.spyOn(span, 'end');
    const tracer = trace.getTracer('test');
    const startSpan = vi.spyOn(tracer, 'startSpan').mockReturnValue(span);
    vi.spyOn(trace, 'getTracer').mockReturnValue(tracer);
    mockCounter();

    void createOtelSecuritySink()(DRIFTED);

    expect(startSpan).toHaveBeenCalledWith('mcp_contract.security');
    expect(attributes['security.event']).toBe('llm.manifest.suspicious');
    expect(end).toHaveBeenCalled();
  });

  it('createOtelSecuritySink opens a linked child span when the active span has ended', () => {
    const origin = { traceId: '1'.repeat(32), spanId: '2'.repeat(16), traceFlags: 1 };
    const ended = trace.wrapSpanContext(origin);
    const addEvent = vi.spyOn(ended, 'addEvent');
    vi.spyOn(trace, 'getActiveSpan').mockReturnValue(ended);
    const { span, attributes } = mockSpan();
    const end = vi.spyOn(span, 'end');
    const tracer = trace.getTracer('test');
    const startSpan = vi.spyOn(tracer, 'startSpan').mockReturnValue(span);
    vi.spyOn(trace, 'getTracer').mockReturnValue(tracer);
    const added = mockCounter();

    void createOtelSecuritySink()(DRIFTED);

    expect(ended.isRecording()).toBe(false);
    expect(addEvent).not.toHaveBeenCalled();
    expect(startSpan).toHaveBeenCalledWith(
      'mcp_contract.security',
      { links: [{ context: origin }] },
      expect.anything(),
    );
    expect(trace.getSpanContext(startSpan.mock.calls[0]?.[2] ?? context.active())).toEqual(origin);
    expect(attributes).toMatchObject({
      'security.event': 'llm.manifest.suspicious',
      'security.definition_hash': 'b'.repeat(64),
      'security.recorded_definition_hash': 'a'.repeat(64),
      'autotel.sampling.tail.keep': true,
    });
    expect(end).toHaveBeenCalled();
    expect(added).toHaveLength(1);
  });

  it('createOtelSecuritySink opens no span while the active span records', () => {
    const { span, events } = mockSpan();
    vi.spyOn(trace, 'getActiveSpan').mockReturnValue(span);
    const startSpan = vi.spyOn(trace.getTracer('test'), 'startSpan');
    mockCounter();

    void createOtelSecuritySink()(DRIFTED);
    void createOtelSecuritySink()(DRIFTED);

    expect(startSpan).not.toHaveBeenCalled();
    expect(events).toHaveLength(2);
  });
});
