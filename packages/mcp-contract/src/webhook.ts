import { byConcern, verdict } from './drift';
import type { Severity } from './drift';
import type { CheckResult } from './formats';

/**
 * A short message to a chat webhook. Slack, Microsoft Teams and Google Chat
 * read `text`; Discord reads `content`.
 */
export async function notifyWebhook(
  url: string,
  message: string,
  fetchFn: typeof fetch = fetch,
): Promise<void> {
  const target = new URL(url);

  if (target.protocol !== 'https:') {
    throw new Error('MCP_CONTRACT_WEBHOOK_URL must be an https URL.');
  }

  const discord = target.hostname === 'discord.com' || target.hostname.endsWith('.discord.com');

  const response = await fetchFn(target, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(discord ? { content: message.slice(0, 1900) } : { text: message }),
    signal: AbortSignal.timeout(15_000),
  });

  if (!response.ok) {
    throw new Error(`The webhook answered ${response.status}.`);
  }
}

const SHOWN = 10;

/** What differs, one line a finding, worst first, with a link to the run or issue. */
export function webhookMessage(
  results: ReadonlyArray<CheckResult>,
  failOn: Severity,
  link: string | undefined,
): string {
  // Worst first before the cut, so ten additions cannot push a dangerous change out of the message.
  const errors = results.flatMap((result) =>
    result.error === undefined ? [] : [`${result.target}: ${result.error}`],
  );

  const findings = results
    .flatMap((result) => result.findings.map((item) => ({ target: result.target, item })))
    .toSorted((a, b) => byConcern(a.item, b.item))
    .map(
      ({ target, item }) =>
        `${target}: ${item.severity} ${item.change} ${item.subject}${item.signals.length > 0 ? ` (${item.signals[0]})` : ''}`,
    );

  const lines = [...errors, ...findings];

  const failing = results.filter(
    (result) => result.error !== undefined || verdict(result.findings, failOn).failed,
  );

  const more = lines.length > SHOWN ? [`and ${lines.length - SHOWN} more`] : [];

  return [
    `mcp-contract: ${failing.length} of ${results.length} MCP servers differ from their record`,
    ...lines.slice(0, SHOWN).map((line) => `• ${line}`),
    ...more,
    ...(link === undefined || link === '' ? [] : [link]),
  ].join('\n');
}
