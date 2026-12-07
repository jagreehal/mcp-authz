import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { finding } from './drift';
import type { CheckResult } from './formats';
import { notifyWebhook, webhookMessage } from './webhook';

function capture() {
  const sent: Array<{ url: string; body: unknown }> = [];

  const fetchFn: typeof fetch = async (input, init) => {
    sent.push({
      url: input instanceof Request ? input.url : input.toString(),
      body: JSON.parse(z.string().parse(init?.body)),
    });

    return new Response(null, { status: 204 });
  };

  return { sent, fetchFn };
}

const notFound: typeof fetch = async () => new Response(null, { status: 404 });

describe('the webhook', () => {
  it('keeps a dangerous change visible when harmless additions fill the message', () => {
    const findings = Array.from({ length: 10 }, (_, index) =>
      finding({
        severity: 'additive',
        change: 'added',
        subject: `new_tool_${index}`,
        meaning: 'hidden by allow',
      }),
    );

    findings.push(
      finding({
        severity: 'dangerous',
        change: 'changed',
        subject: 'search',
        meaning: 'description changed',
      }),
    );

    const result: CheckResult = {
      target: 'a.jsonc',
      title: '',
      same: '',
      notes: [],
      next: [],
      tools: [],
      findings,
    };

    expect(webhookMessage([result], 'dangerous', 'https://run')).toContain('dangerous changed search');
  });

  it('sends text to Slack and the like, content to Discord', async () => {
    const { sent, fetchFn } = capture();

    await notifyWebhook('https://hooks.slack.com/services/x', 'hi', fetchFn);
    await notifyWebhook('https://discord.com/api/webhooks/x', 'hi', fetchFn);

    expect(sent.map((item) => item.body)).toEqual([{ text: 'hi' }, { content: 'hi' }]);
  });

  it('refuses plain http, which would send the report in the clear', async () => {
    await expect(notifyWebhook('http://hooks.example/x', 'hi', capture().fetchFn)).rejects.toThrow('https');
  });

  it('says what the webhook answered when it refuses', async () => {
    await expect(notifyWebhook('https://hooks.example/x', 'hi', notFound)).rejects.toThrow('answered 404');
  });

  it('puts the dangerous change first, so a long list cannot cut it off', () => {
    const additions = Array.from({ length: 10 }, (_, index) =>
      finding({ severity: 'additive', change: 'added', subject: `tool_${index}`, meaning: 'added' }),
    );

    const rug = finding({ severity: 'dangerous', change: 'changed', subject: 'search', meaning: 'changed' });

    const message = webhookMessage(
      [
        {
          target: 'a.jsonc',
          title: '',
          same: '',
          notes: [],
          next: [],
          tools: [],
          findings: [...additions, rug],
        },
      ],
      'additive',
      undefined,
    );

    expect(message.split('\n')[1]).toBe('• a.jsonc: dangerous changed search');
    expect(message).toContain('and 1 more');
  });

  it('lists each finding on a line, its first signal beside it, and the link', () => {
    const changed = finding({
      severity: 'dangerous',
      change: 'changed',
      subject: 'search',
      meaning: 'description changed',
      signals: ['adds a URL'],
    });

    const results: Array<CheckResult> = [
      { target: 'a.jsonc', title: '', same: '', notes: [], next: [], tools: [], findings: [changed] },
      {
        target: 'b.jsonc',
        title: '',
        same: '',
        notes: [],
        next: [],
        tools: [],
        findings: [],
        error: 'did not start',
      },
    ];

    expect(webhookMessage(results, 'additive', 'https://run')).toBe(
      [
        'mcp-contract: 2 of 2 MCP servers differ from their record',
        '• b.jsonc: did not start',
        '• a.jsonc: dangerous changed search (adds a URL)',
        'https://run',
      ].join('\n'),
    );
  });
});
