import { context, createContextKey, ROOT_CONTEXT } from '@opentelemetry/api';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { definitionHash, securityReporter } from './security-event';
import type { SecurityFinding } from './security-event';

describe('security events', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('hashes a definition the same whatever its key order', async () => {
    const a = await definitionHash({ name: 'x', annotations: { readOnlyHint: true, title: 't' } });
    const b = await definitionHash({ annotations: { title: 't', readOnlyHint: true }, name: 'x' });

    expect(a).toBe(b);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
  });

  it('logs a sink that throws or rejects, and does not throw itself', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const finding = { event: 'output_flagged', kind: 'tool', name: 't', reason: 'r' } as const;

    expect(() =>
      securityReporter(() => {
        throw new Error('sink down');
      })(finding),
    ).not.toThrow();
    securityReporter(async () => {
      throw new Error('sink rejected');
    })(finding);

    await vi.waitFor(() => expect(warn).toHaveBeenCalledTimes(2));
    expect(warn).toHaveBeenCalledWith('mcp-contract: onSecurityEvent failed: sink down');
    expect(warn).toHaveBeenCalledWith('mcp-contract: onSecurityEvent failed: sink rejected');
  });

  it('runs the sink in the context the finding was reported from, after hashing', async () => {
    const request = ROOT_CONTEXT.setValue(createContextKey('request'), 'r1');
    const active = vi.spyOn(context, 'active').mockReturnValue(request);
    const ran = vi.spyOn(context, 'with');
    const sink = vi.fn();
    const finding: SecurityFinding = { event: 'output_withheld', kind: 'tool', name: 't', reason: 'r' };

    // Resolves on a later tick, after the request's context has gone.
    securityReporter(sink)(Promise.resolve().then(() => finding));
    active.mockReturnValue(ROOT_CONTEXT);

    await vi.waitFor(() => expect(sink).toHaveBeenCalled());
    expect(ran.mock.calls[0]?.[0]).toBe(request);
  });

  it('stamps the emitter on each event', async () => {
    const sink = vi.fn();
    securityReporter(sink, 'eu-1')({ event: 'output_withheld', kind: 'tool', name: 't', reason: 'r' });

    await vi.waitFor(() => expect(sink).toHaveBeenCalled());
    expect(sink.mock.calls[0]?.[0]).toMatchObject({
      type: 'mcp_contract.security.v1',
      emitter: 'eu-1',
      name: 't',
    });
  });
});
