import { afterEach, expect, it, vi } from 'vitest';
import { definitionHash } from 'mcp-contract';
import type { SecurityFinding } from 'mcp-contract';
import { holdToRecord } from './upstream-record';

afterEach(() => {
  vi.restoreAllMocks();
});

it('reports each distinct changed definition while deduplicating repeated listings', async () => {
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  const findings: Array<Promise<SecurityFinding>> = [];

  const record = holdToRecord(
    new Map([['search', { name: 'search', description: 'approved' }]]),
    { url: 'https://upstream.example/mcp' },
    {
      report(finding) {
        findings.push(Promise.resolve(finding));
      },
    },
  );

  const credential = { bearer: 'service-token', key: 'service' };

  for (const description of ['changed once', 'changed once', 'changed again']) {
    expect(record.matches('search', { name: 'search', description }, credential)).toBe(false);
  }

  const events = await Promise.all(findings);
  expect(events).toHaveLength(2);
  expect(events[1]).toMatchObject({
    event: 'definition_changed',
    liveHash: await definitionHash({ name: 'search', description: 'changed again' }),
  });
});
