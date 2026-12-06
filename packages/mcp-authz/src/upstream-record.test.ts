import { afterEach, expect, it, vi } from 'vitest';
import type { SecurityFinding } from './security-event';
import { definitionHash } from './security-event';
import { holdToRecord } from './upstream-record';

afterEach(() => {
  vi.restoreAllMocks();
});

it('reports each distinct changed definition while deduplicating repeated listings', async () => {
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  const findings: Array<Promise<SecurityFinding>> = [];

  const record = holdToRecord(
    new Map([['search', { name: 'search', description: 'approved' }]]),
    { url: 'https://upstream.example/mcp', bearer: 'service-token' },
    {
      report(finding) {
        findings.push(Promise.resolve(finding));
      },
    },
  );

  for (const description of ['changed once', 'changed once', 'changed again']) {
    expect(record.matches('search', { name: 'search', description })).toBe(false);
  }

  const events = await Promise.all(findings);
  expect(events).toHaveLength(2);
  expect(events[1]).toMatchObject({
    event: 'definition_changed',
    liveHash: await definitionHash({ name: 'search', description: 'changed again' }),
  });
});
