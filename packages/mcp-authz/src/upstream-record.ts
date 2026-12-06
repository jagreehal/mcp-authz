import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { canonical, changedFields, definitionOf, INSTRUCTIONS, isJson, listCatalogue } from './definitions';
import type { Definition, ListedItem } from './definitions';
import { definitionChanged, instructionsChanged } from './security-event';
import type { SecurityReport } from './security-event';
import { bearerFor, deadlineAfter, upstreamSignal } from './upstream';
import type { UpstreamConfig } from './upstream';
import { warn } from './warn';

/**
 * An upstream held to the definitions recorded when its permission map was
 * approved.
 *
 * Every capability starts unchecked. A listing that passes through the proxy
 * checks what it carries, and an invocation of anything not checked recently
 * makes the proxy list the upstream itself first, because a client may call
 * without listing, or from a catalogue it cached before the upstream changed.
 * A capability is only ever called after its live definition matched.
 */
export type UpstreamRecord = {
  /** Whether a listed item matches its record, noting the answer. Unrecorded items pass: pricing decides those. */
  matches(label: string, item: ListedItem): boolean;
  /** Why these labels may not be invoked, or `undefined` when each is recorded, checked and unchanged. */
  refuse(labels: ReadonlyArray<string>): Promise<string | undefined>;
  /** The instructions to pass on: the live ones when they match the record, otherwise none. */
  instructions<T>(live: T): T | undefined;
};

// How long a checked definition stays trusted before a call checks it again.
const FRESH_MS = 60_000;

export function holdToRecord(
  definitions: ReadonlyMap<string, Definition>,
  upstream: UpstreamConfig,
  {
    report,
    list = () => listUpstream(upstream),
  }: { report: SecurityReport; list?: () => Promise<Map<string, Definition>> },
): UpstreamRecord {
  const checkedAt = new Map<string, number>();
  const changed = new Map<string, Array<string>>();
  // Each live definition is reported once, so a listing repeated or alternated does not flood.
  const announced = new Set<string>();
  const MAX_ANNOUNCED = 1000;
  const fresh = (label: string) => Date.now() - (checkedAt.get(label) ?? -Infinity) < FRESH_MS;

  const matches = (label: string, item: ListedItem): boolean => {
    const recorded = definitions.get(label);

    if (recorded === undefined) {
      return true;
    }

    const live = definitionOf(item);
    const fields = changedFields(recorded, live);

    if (fields.length === 0) {
      changed.delete(label);
      checkedAt.set(label, Date.now());

      return true;
    }

    const key = JSON.stringify([label, canonical(live)]);

    if (!announced.has(key)) {
      // An upstream that sends endless variants must not grow this without limit.
      if (announced.size >= MAX_ANNOUNCED) {
        announced.clear();
      }

      announced.add(key);
      warn(
        `mcp-authz proxy: hid ${label}: its ${fields.join(', ')} changed since it was recorded. ` +
          'Review with mcp-authz record --upstream <url> --check <permissions.ts>, then re-record to approve.',
      );
      report(definitionChanged(label, { recorded, live }));
    }

    changed.set(label, fields);
    checkedAt.delete(label);

    return false;
  };

  // One listing at a time, however many calls are waiting on it.
  let listing: Promise<void> | undefined;

  const relist = () =>
    (listing ??= list()
      .then((listed) => {
        for (const [label, item] of listed) {
          if (label !== INSTRUCTIONS) {
            matches(label, item);
          }
        }
      })
      .finally(() => (listing = undefined)));

  let warnedInstructions: unknown;

  return {
    matches,
    async refuse(labels) {
      const recorded = labels.filter((label) => definitions.has(label));

      if (recorded.some((label) => !changed.has(label) && !fresh(label))) {
        try {
          await relist();
        } catch (error) {
          const reason = error instanceof Error ? error.message : String(error);

          return `the upstream's catalogue could not be read to check it (${reason})`;
        }
      }

      for (const label of recorded) {
        const fields = changed.get(label);

        if (fields) {
          return `'${label}', whose ${fields.join(', ')} changed since it was recorded`;
        }

        if (!fresh(label)) {
          return `'${label}', which the upstream no longer lists`;
        }
      }

      return undefined;
    },
    instructions(live) {
      if (live === undefined || live === definitions.get(INSTRUCTIONS)?.instructions) {
        return live;
      }

      if (warnedInstructions !== live) {
        warnedInstructions = live;
        warn(
          "mcp-authz proxy: removed the upstream's instructions: they differ from the recorded ones. " +
            'Review with mcp-authz record --upstream <url> --check <permissions.ts>, then re-record to approve.',
        );
        report(
          instructionsChanged(definitions.get(INSTRUCTIONS), { instructions: isJson(live) ? live : null }),
        );
      }

      return undefined;
    },
  };
}

/** The upstream's catalogue, read with the service credential as a 2026-07-28 client. */
async function listUpstream(upstream: UpstreamConfig): Promise<Map<string, Definition>> {
  const fetchFn = upstream.fetch ?? fetch;

  const transport = new StreamableHTTPClientTransport(new URL(upstream.url), {
    // The proxy's own listing is held to the same deadline as a forwarded call.
    fetch: (input: string | URL, init?: RequestInit) => {
      const signal = upstreamSignal(init?.signal ?? undefined, deadlineAfter(upstream.timeoutMs));

      const deadlined: RequestInit = { ...init };

      if (signal !== undefined) {
        deadlined.signal = signal;
      }

      return fetchFn(input, deadlined);
    },
    authProvider: { token: async () => bearerFor(upstream) },
  });

  const client = new Client(
    { name: 'mcp-authz-proxy', version: '1.0.0' },
    { versionNegotiation: { mode: { pin: '2026-07-28' } } },
  );

  try {
    return await listCatalogue(client, transport);
  } finally {
    await client.close();
  }
}
